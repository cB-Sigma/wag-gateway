# Claude's Enterprise Managed Auth (auto-connect)

On Claude Team and Enterprise plans, an administrator can connect the organization's people to an MCP server
automatically: no OAuth consent screen per person. Anthropic calls this **Enterprise Managed Auth** (EMA) or
**auto-connect**. Claude presents the MCP server's authorization server with an
[ID-JAG](id-jag.md) for the signed-in person and exchanges it for an access token. wag-gateway can be that
authorization server, so the person's Claude sessions reach your systems only through the gateway: through its
policies, the [external policy](../external-policy.md) if you use one, and its audit log.

It needs no Claude API spend and no secret in anyone's session: Claude (or your identity provider) vouches for the
person. Anthropic's own pages are the reference:
[Enterprise Managed Auth for connectors](https://claude.com/docs/connectors/building/enterprise-managed-auth) and
[Auto-connect your organization's apps](https://support.claude.com/en/articles/15537633).

!!! note "Scope"
    Auto-connect covers MCP connectors. It doesn't give Claude Code's shell commands (`aws`, `vault`, `ssh`) an
    identity. To route those through the gateway too, expose them as MCP tools, and make your systems trust only
    the gateway's tokens.

## How it works

1. A person in your Claude organization uses your MCP server's connector.
2. Claude signs, or gets from your identity provider, an ID-JAG naming that person, with `aud` = the gateway's
   issuer and `client_id` = Claude's client.
3. Claude sends it to the gateway's token endpoint with the `jwt-bearer` grant, authenticating as its client
   (`https://claude.ai/oauth/mcp-oauth-client-metadata/confidential_client`, a
   [Client ID Metadata Document](cimd.md) with `private_key_jwt`).
4. The gateway verifies the assertion and the client, finds the local user, applies the policy and issues a token
   for the MCP server: its own JWT, or Vault, AWS, Google Cloud or Keycloak credentials as the policy says.
5. Claude calls the MCP server with that token. When it expires, Claude repeats steps 2-4 without the person.

There are two kinds of assertion:

| Kind | Issuer | The person is found by |
| --- | --- | --- |
| **Claude-issued** | `https://identity.anthropic.com/issuers/<issuer-id>`, one per Claude organization | email: the address of the person's Claude account |
| **IdP-issued** (Okta today) | your identity provider's issuer | subject (`sub`), as for any ID-JAG |

## Configure the gateway

A complete configuration for Claude-issued assertions. Replace the issuer with the one Claude shows you (below).

```yaml
issuer: https://auth.example.com
signing:
  key_file: /run/secrets/wag-signing-key.pem

identity_providers:
  - name: claude-acme                     # one entry per Claude organization
    issuer: https://identity.anthropic.com/issuers/q8Zr2kT   # copied from Claude, exactly
    keys: {discovery: true}               # Claude publishes issuer and jwks_uri at .well-known/openid-configuration
    algorithms: [ES256, RS256]
    trust_email: true                     # Claude-issued assertions name people by email
    email_verified_by_issuer: true        # ...the address of their Claude account, with no email_verified claim
    # aud_tenants: [acme]                 # only if you enter a Tenant ID in Claude; then it is required
    default_resource: https://mcp.example.com/mcp

cimd:
  enabled: true
  allowed_hosts: [claude.ai]              # Claude's client documents and keys are on claude.ai

pseudonym_key_file: /run/secrets/pseudonym-key   # needed for links by email

users:
  - name: alex
    links:
      - identity_provider: claude-acme
        email: alex@example.com           # the address of Alex's Claude account

policies:
  - name: claude-mcp
    identity_provider: claude-acme
    match:
      users: [alex]                       # or all_users: true
      clients: [https://claude.ai/oauth/mcp-oauth-client-metadata/confidential_client]
    resources: [https://mcp.example.com/mcp]
    scopes:
      allowed: [tickets:read, tickets:write]
      default: [tickets:read]
    token_ttl: 1h                         # Claude renews it without the person; keep it short
```

- **The issuer is matched exactly**, path included. Claude organizations differ only in the path, so never trust
  `identity.anthropic.com` as a whole.
- **Link only addresses you have verified belong to that person.** What makes an email link safe is your
  `users` entry, not the assertion: an issuer URL isn't a secret, and the address is whatever the Claude
  organization says. The gateway signs people in only through the links you configure, never by creating users.
- **`pseudonym_key_file`**: tokens record a keyed id of the email link, never the address. See the
  [configuration reference](../reference/configuration.md).
- **More than one instance:** set `replay.type: redis`. The default memory store is per instance, so an assertion
  could otherwise be redeemed once at each. See [Running in production](production.md).
- **`email_verified_by_issuer`** is accepted only on a Claude issuer (`https://identity.anthropic.com/issuers/<id>`),
  never on your identity provider's entry, whose `email` may be any address its administrators set. It stands in for
  a missing `email_verified` only: an assertion that says `email_verified: false` is refused. Turning it off stops
  new tokens; tokens already issued stay valid until they expire (`token_ttl`), at the MCP server and at `/ssh/sign`.

For **IdP-issued** assertions (Okta), add your identity provider as for any [ID-JAG](idjag-okta.md) and link people by
subject, without `email_verified_by_issuer`. In Okta's Cross App Access setup, give Claude's client ID as
`https://claude.ai/oauth/mcp-oauth-client-metadata/confidential_client`: the assertion's `client_id` must equal the
client Claude authenticates as.

## Configure the MCP server

Publish [protected resource metadata](mcp.md) (RFC 9728) at the MCP server with:

- `resource`: the MCP server's URL, **exactly** as in the policy's `resources`. The gateway compares resources byte
  for byte, so `https://mcp.example.com/mcp` and `https://mcp.example.com/mcp/` are different. If Claude can't
  read the metadata it falls back to the server's origin, which the gateway refuses.
- `authorization_servers`: the gateway's `issuer`.

The MCP server accepts only the gateway's tokens: verify them with the gateway's keys at `/jwks.json`, as in
[MCP servers](mcp.md).

## Set it up in Claude

You need an Owner or Primary Owner of a Team or Enterprise organization.

1. **Add the MCP server as a custom connector** for the organization. An email to `mcp-review@anthropic.com` is needed
   only to test at the URL of a published directory listing from another organization, as
   [Anthropic describes](https://claude.com/docs/connectors/building/enterprise-managed-auth#add-your-connector-and-run-the-connection-test).
2. **Open the connector and choose Set up on the Auto-connect row.** Under **Identity source**, choose
   **Claude-issued** (or **IdP-managed** for Okta).
3. **Copy the Issuer URL** Claude shows into the gateway's `identity_providers[].issuer`, and restart the gateway.
   If you enter a **Tenant ID**, put the same value in `aud_tenants`.
4. **Click Test connection.** Claude shows each step, what it sent and what came back. A mistyped issuer, a wrong
   `aud` or tenant, a refused `resource` and an expired assertion all show as `invalid_client` "client
   authentication failed" (see below): the gateway's log line `ID-JAG refused before the client's document was
   fetched` has the actual reason.

## What differs from Anthropic's recommendations

wag-gateway meets Anthropic's checks for the assertion and the token request. Where it differs:

| Anthropic | wag-gateway |
| --- | --- |
| Express admin setup: a **Connect** button, the `ema_issuer:manage` scope and a setup endpoint | Not supported: the gateway has no sign-in pages. Register the issuer in the configuration (step 3). |
| Refuse a bad assertion with `invalid_grant`, a bad `resource` with `invalid_target` | Claude's client is a metadata document, so the gateway checks the assertion before fetching it and authenticating Claude. Every refusal at that stage (issuer, signature, `aud`, tenant, `client_id`, `resource`, time) is an opaque `invalid_client`, so an unauthenticated caller can't test assertions. After Claude is authenticated come a replayed assertion (`invalid_grant`), a grant naming several resources without a `resource` parameter (`invalid_target`), and a person who is unlinked or not allowed by policy (`access_denied`). The gateway's log has the reason. |
| Accept Claude's public client (`https://claude.ai/oauth/mcp-oauth-client-metadata`) as well as `/confidential_client` | Only `/confidential_client`, which authenticates with `private_key_jwt`. Claude uses it because the gateway advertises `private_key_jwt`. |
| A `resource` claim naming several servers, without a `resource` parameter, passes | Refused: send the `resource` parameter (Claude does). |
| `aud_tenant` ignored when you use no tenant IDs | Refused when `aud_tenants` isn't set: don't enter a Tenant ID in Claude unless you set `aud_tenants`. |
| Ignore a trailing slash, host case and default port in `resource` | Exact match: publish the same string in the metadata and the policy. |
| `aud_tenant` optional | Required when `aud_tenants` is set; omit `aud_tenants` if you don't enter a Tenant ID. |
| A person unknown to the workspace: `access_denied` naming the cause | `access_denied`, with the same description for every refused person, so a client can't tell who is linked. |

## What was tested, and what wasn't

The gateway's tests replay Claude's documented token request against stand-ins for `claude.ai` and
`identity.anthropic.com`, using the fields of Claude's published client documents (`client_id`, `jwks_uri`,
`private_key_jwt` with ES256) and a Claude-issued assertion in Anthropic's documented shape. They also check
Anthropic's "cases to check before launch", each refused for its own reason (checked in the gateway's log) with no
token issued:

- another organization's issuer, differing only in its path, with its keys published;
- a replayed assertion;
- a wrong `aud`, `aud_tenant` or `client_id`, or a missing `aud_tenant`;
- a foreign `resource` claim or parameter;
- an expired assertion;
- an unknown address, and `email_verified: false`.

A removed or replaced issuer is simply no longer in the configuration. One issuer can't be registered twice: the
gateway refuses such a configuration.

**Not verified:** a real Claude organization, Okta as the identity provider, and which `aud` Claude puts in its client
assertion. The gateway accepts its own `issuer` there; if Claude sends the token endpoint's URL instead, every request
fails at client authentication.
