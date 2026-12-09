# Own JWT (default)

The `jwt` backend issues an RFC 9068 access token signed with the gateway's key. It is the default: with no
`backends:` section, every policy uses it.

```yaml
# fragment: add to a complete configuration
backends:
  - name: default
    type: jwt
    config:
      subject: prefixed     # or original
```

Header: `{"typ":"at+jwt","alg":"ES256","kid":"<thumbprint>"}`. Claims:

| Claim | Value |
| --- | --- |
| `iss` | the gateway's issuer |
| `sub` | `<registration>:<agent sub>` (`prefixed`, unique across registrations) or the agent's `sub` (`original`; only if all trusted issuers use globally unique subjects, such as Anthropic's `wimse://` URIs) |
| `aud` | the requested resource |
| `iat`, `nbf`, `exp`, `jti` | `exp` = now + the policy's `token_ttl` |
| `client_id` | `wag:<registration>` |
| `scope` | granted scopes |
| `wag` | `{iss, sub, tenant, workspace, agent_id, platform, aud_tenant, registration, policy}`; never `nickname` |

Resource servers verify it with the gateway's JWKS (`/jwks.json`); see [MCP servers](../guides/mcp.md).
