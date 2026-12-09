# What is a Workload Authorization Grant (WAG)?

A **Workload Authorization Grant (WAG)** is a JWT that a platform hosting many workloads (an AI-agent platform is the
motivating case) signs for one workload and that the workload presents at a third party's OAuth token endpoint. It is
described in an individual Internet-Draft at the IETF, [draft-carleton-workload-authz-grant](https://datatracker.ietf.org/doc/html/draft-carleton-workload-authz-grant) (no formal IETF
standing yet), and builds on RFC 7523 (JWT bearer
grants). It is live in Claude: a public beta in Claude Tag and a private beta in Claude Managed Agents
([Anthropic's announcement](https://claude.com/resources/articles/workload-authorization-grant)).

Issuers include agent platforms (Claude Managed Agents, Claude Tag) and agentic identity providers such as Defakto.
Workload attestation before signing is the issuer's choice, not part of WAG.

The point: an administrator trusts the platform's **issuer** once. After that, any agent of that platform can ask for a
token without per-agent registration, and the authorization server's own policy decides what it gets.

## The request

```http
POST /token HTTP/1.1
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer
&assertion=eyJhbGciOiJFUzI1NiIsInR5cCI6Im9hdXRoLXdhZytqd3QiLCJraWQiOiJrZXktMSJ9...
&resource=https://mcp.example.com/mcp
&scope=tickets:read
```

No client id, no client secret. `resource` (RFC 8707) names the API the token is for.

## The grant

```json
{ "typ": "oauth-wag+jwt", "alg": "ES256", "kid": "key-2026-10" }
.
{
  "iss": "https://identity.anthropic.com/issuers/iss_abcdefghijklmnopqrstuv",
  "sub": "wimse://identity.anthropic.com/issuers/iss_abcdefghijklmnopqrstuv/agent/agent_011CYm1BLqPXpQRk5khsSXrs",
  "aud": ["https://auth.example.com"],
  "iat": 1796745600, "nbf": 1796745585, "exp": 1796745645,
  "jti": "K7QZ3M2XVBN4WJ5RT6YHCD2PLE",
  "tenant": "iss_abcdefghijklmnopqrstuv",
  "workspace": "wrkspc_01JwQvzr7rXLA5AGx3HKfFUJ",
  "agent_id": "agent_011CYm1BLqPXpQRk5khsSXrs",
  "platform": "managed_agents",
  "nickname": "Ticket triage",
  "scope": "tickets:read"
}
```

| Claim | Meaning |
| --- | --- |
| `iss` | The Workload Identity Provider (an https URL). You register it once. |
| `sub` | The agent. Opaque, never reassigned, case-sensitive. Identify agents by `iss` + `sub`, never `sub` alone. |
| `aud` | Your authorization server's issuer identifier. Anthropic sends a one-element array. |
| `iat`, `exp`, `nbf`, `jti` | Freshness and single use. Anthropic's grants live 45 seconds. |
| `tenant`, `workspace`, `agent_id`, `platform` | Platform claims you can write policy on. |
| `nickname` | Display only. Never use it for authorization. |
| `scope` | Scopes the platform asserts; the authorization server decides what to grant. |

## What the authorization server must do

From the draft and Anthropic's acceptor contract:

1. Match `iss` (and, for a shared issuer, a tenant claim) to exactly one registration.
2. Verify the signature only with that issuer's keys (from its discovery document or JWKS), never with keys named in
   the token. Refuse `typ` other than `oauth-wag+jwt`, `alg: none` and HMAC.
3. Check `aud`, `exp`, `nbf`, `iat`, and that `jti` was not used before.
4. Apply your policy per agent (not per issuer: issuer-only policy lets every agent of an organization in).
5. Return an access token audience-restricted to `resource`, with `expires_in`, and no refresh token.
6. On failure, return `invalid_grant`, `invalid_scope` or `invalid_target` with a description that says who must act.

wag-gateway does all of this; the [security model](security.md) lists every check and where the gateway goes further
than the draft.

## Related specifications

- [Anthropic: accept workload authorization grants](https://platform.claude.com/docs/en/managed-agents/accept-workload-authorization-grants)
- [Claude Tag: connect an authorization server](https://claude.com/docs/claude-tag/admins/federated-access/authorization-server)
- [MCP extension: workload identity federation](https://github.com/modelcontextprotocol/ext-auth/blob/main/specification/experimental/workload-identity-federation.mdx)
- RFC 7523 (JWT bearer), RFC 8707 (resource indicators), RFC 8414 (AS metadata), RFC 9068 (JWT access tokens),
  RFC 9728 (protected resource metadata)
