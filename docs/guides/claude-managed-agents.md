# Claude Managed Agents

Claude Managed Agents send a Workload Authorization Grant (WAG) to your token endpoint when an agent connects to your
MCP server with a `wag` credential. This guide makes wag-gateway that token endpoint. Anthropic's side is described in
[Accept workload authorization grants](https://platform.claude.com/docs/en/managed-agents/accept-workload-authorization-grants).
WAG is in private beta in Claude Managed Agents (by request,
<https://claude.com/form/workload-authorization-grants>).

## Configuration

```yaml
issuer: https://wag.example.com            # public https URL of the gateway (TLS at your proxy)
listen: ":8080"

signing:
  key_file: /run/secrets/wag-signing-key.pem   # wag-gateway keygen

replay:
  type: memory                             # one instance; use redis for more (see Running in production)

issuers:
  # One registration per customer organization, never one per agent.
  - name: acme
    issuer: https://identity.anthropic.com/issuers/iss_abcdefghijklmnopqrstuv
    keys:
      discovery: true                      # reads the issuer's metadata; its issuer must match exactly
    algorithms: [ES256]
    max_assertion_lifetime: 60s            # Anthropic issues 45 s grants
    # aud_tenants: [acme-prod, acme-sandbox]   # only if the customer sets aud_tenant on its credentials

policies:
  # Per agent or workspace, not per issuer.
  - name: acme-triage
    issuer: acme
    match:
      workspace: [wrkspc_01JwQvzr7rXLA5AGx3HKfFUJ]
    resources: [https://mcp.example.com/mcp]
    scopes:
      allowed: [tickets:read, comments:write]
      default: [tickets:read]
    token_ttl: 5m
```

- **The issuer** (`https://identity.anthropic.com/issuers/iss_...`) is the customer organization's. Get it from the
  customer over a channel where you can confirm who they are.
- **`aud_tenants`:** if one customer has several accounts with you, give each an identifier, ask the customer to set
  it as `aud_tenant` on their credential, and list the identifiers. Without `aud_tenants`, a grant that carries
  `aud_tenant` is refused.
- **Policy per agent.** Anthropic warns that checking only the issuer lets every agent of the organization in. Narrow by
  `workspace` or `agent_id`; `all_agents: true` is there only for when the customer really wants one policy for all
  their agents.

## Set up the MCP server and Anthropic's side

1. **Publish protected resource metadata (RFC 9728)** on your MCP server that lists the gateway first:

    ```json
    {
      "resource": "https://mcp.example.com/mcp",
      "authorization_servers": ["https://wag.example.com"]
    }
    ```

    Anthropic reads it, then the gateway's metadata at
    `https://wag.example.com/.well-known/oauth-authorization-server`, which advertises
    `urn:ietf:params:oauth:grant-type:jwt-bearer` and `urn:ietf:params:oauth:grant-profile:wag`. For an MCP server
    in Go, `protectedresource` does this for you ([MCP servers](mcp.md)).

2. **Accept the gateway's tokens** on the MCP server: signature from `https://wag.example.com/jwks.json`, `iss`, `aud`
   = your MCP server's URL, `exp`, `typ: at+jwt` ([MCP servers](mcp.md)).

3. **In Claude**, the customer gives the agent a `wag` credential for your MCP server, as Anthropic's page describes.

## Test it

Before real agents connect:

```sh
wag check https://mcp.example.com/mcp      # follows the MCP metadata to the gateway and lints both
```

It checks that the authorization server advertises the jwt-bearer grant and the WAG profile, that `issuer` matches
and that the token endpoint is `https`. Exit status 0 means no errors.

Then exercise the policy with a [stand-in issuer](index.md#stand-in-issuer) on a staging gateway (registered as
`acme`) and the claims Anthropic's grants carry:

```sh
wag mint -seed staging -aud https://wag.example.com \
    -sub wimse://wip.example.com/issuers/test/agent/agent_011CYm1BLqPXpQRk5khsSXrs \
    -claim workspace=wrkspc_01JwQvzr7rXLA5AGx3HKfFUJ -claim agent_id=agent_011CYm1BLqPXpQRk5khsSXrs |
  wag redeem -resource https://mcp.example.com/mcp https://wag.example.com/token
```

**Success:** `HTTP 200` with `access_token`, `token_type: Bearer`, `expires_in: 300` and `scope: tickets:read`, never a
refresh token. With the default backend the token is an RFC 9068 JWT whose `aud` is the MCP server's URL. Anthropic
renews it by signing a new grant before `expires_in` runs out. The gateway logs `token issued` with the agent, policy
and resource.

**Failure:** another workspace gets `invalid_grant` ("no policy allows this agent"); another MCP server gets
`invalid_target`; a grant from an issuer you haven't registered gets `invalid_grant` ("the assertion's issuer is not a
trusted workload identity provider"). See [Troubleshooting](../reference/troubleshooting.md).

With real grants, `wag verify -aud https://wag.example.com -issuer https://identity.anthropic.com/issuers/iss_... grant.jwt`
checks one exactly as the gateway would, without spending it.

## Anthropic's checks, mapped

| Anthropic check | Where |
| --- | --- |
| 1 Issuer matches a stored customer issuer | registration match |
| 2 Signature with the issuer's key by `kid`; `alg` equals the key's; never `none`/HMAC | validator; keys from discovery only |
| 3 `typ` is `oauth-wag+jwt` | validator |
| 4 `aud` is exactly your issuer (string or only array item) | validator |
| 5 Time between `nbf` and `exp`, `iat` with small skew | validator (`clock_skew`, default 10 s, at most 60 s) |
| 6 `resource` is an MCP server this customer may use | policy `resources` |
| 7 `aud_tenant` required when used, belongs to the customer | registration `aud_tenants` |
| 8 Caller policy by workspace or `agent_id`; never `nickname` | policy `match` |
| 9 Scopes allowed, or your default | policy `scopes` |
| 10 `jti` not used before | replay cache (memory or Redis), consumed after policy |
