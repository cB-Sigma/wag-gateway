# Claude Managed Agents

Claude Managed Agents send a Workload Authorization Grant (WAG) to your token endpoint when an agent connects to your
MCP server with a `wag` credential. This page wires wag-gateway to it. Anthropic's side is described in
[Accept workload authorization grants](https://platform.claude.com/docs/en/managed-agents/accept-workload-authorization-grants).

## 1. Point your MCP server at the gateway

Anthropic discovers your token endpoint through MCP authorization: your MCP server's protected resource metadata
(RFC 9728) lists an authorization server, and Anthropic reads that server's metadata. List wag-gateway first:

```json
{
  "resource": "https://mcp.example.com/mcp",
  "authorization_servers": ["https://wag.example.com"]
}
```

wag-gateway's metadata already advertises `urn:ietf:params:oauth:grant-type:jwt-bearer` and
`urn:ietf:params:oauth:grant-profile:wag`. For an MCP server written in Go, see [MCP servers](mcp.md).

## 2. Register each customer's issuer

Each customer organization has its own issuer, `https://identity.anthropic.com/issuers/iss_...`. Get it from the
customer over a channel where you can confirm who they are, then add one registration:

```yaml
issuers:
  - name: acme
    issuer: https://identity.anthropic.com/issuers/iss_abcdefghijklmnopqrstuv
    keys:
      discovery: true          # reads /.well-known/openid-configuration under the issuer; issuer must match exactly
    algorithms: [ES256]
    max_assertion_lifetime: 60s   # Anthropic issues 45 s grants
```

If one customer has several accounts with you, give each an identifier, ask the customer to set it as `aud_tenant` on
their credential, and list the identifiers:

```yaml
    aud_tenants: [acme-prod, acme-sandbox]
```

## 3. Write policy per agent, not per issuer

Anthropic warns that checking only the issuer lets every agent of the organization in. Narrow by workspace or agent:

```yaml
policies:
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

Use `all_agents: true` only when the customer really wants one policy for all their agents.

## 4. What the agent gets

A JSON token response with `access_token`, `token_type: Bearer`, `expires_in` and `scope`, never a refresh token.
With the default backend the token is an RFC 9068 JWT with `aud` set to the MCP server's URL. Anthropic renews it by
signing a new grant before `expires_in` runs out.

## Checks, mapped to Anthropic's list

| Anthropic check | Where |
| --- | --- |
| 1 Issuer matches a stored customer issuer | registration match |
| 2 Signature with the issuer's key by `kid`; `alg` equals the key's; never `none`/HMAC | validator; keys from discovery only |
| 3 `typ` is `oauth-wag+jwt` | validator |
| 4 `aud` is exactly your issuer (string or only array item) | validator |
| 5 Time between `nbf` and `exp`, `iat` with small skew | validator (skew ≤ 30 s) |
| 6 `resource` is an MCP server this customer may use | policy `resources` |
| 7 `aud_tenant` required when used, belongs to the customer | registration `aud_tenants` |
| 8 Caller policy by workspace or `agent_id`; never `nickname` | policy `match` |
| 9 Scopes allowed, or your default | policy `scopes` |
| 10 `jti` not used before | replay cache (memory or Redis), consumed after policy |
