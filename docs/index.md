# wag-gateway

**Accept AI agents' Workload Authorization Grants (WAG) in front of the identity you already run.**

wag-gateway is a small, self-hosted OAuth authorization server. AI-agent platforms such as Claude Managed Agents and
Claude Tag give every agent a short-lived signed JWT, a **Workload Authorization Grant (WAG)**
([draft-carleton-workload-authz-grant](https://datatracker.ietf.org/doc/html/draft-carleton-workload-authz-grant)).
The agent presents it at an OAuth token endpoint. wag-gateway is that token endpoint: it checks the grant, applies
your policy, and returns a token from a backend you choose.

```mermaid
flowchart LR
  P[Agent platform<br/>signs a WAG per agent] -- WAG --> A[Agent]
  A -- "POST /token<br/>jwt-bearer + WAG + resource" --> G[wag-gateway<br/>validate, policy, replay]
  G --> B1[own RFC 9068 JWT]
  G --> B2[Vault / OpenBao token<br/>or SSH certificate]
  G --> B3[Microsoft Entra token]
  G --> B4[Keycloak / Ory Hydra token]
  A -- access token --> R[Your API or MCP server]
```

## Why

- **No secret per agent.** You trust the platform's issuer once. New agents need no registration and no client
  secret; your policy decides what each one may do.
- **Your identity stays in charge.** The gateway never forwards the WAG. It authenticates to Vault, Entra, Keycloak or
  Hydra as itself and asks for a token scoped by your rules, or it issues its own short-lived JWT.
- **Safe on its own.** It works standalone with safe defaults. Every integration only narrows access, and every
  failure path refuses.

## What it checks

Every grant is a compact JWS with `typ: oauth-wag+jwt`, signed with an allow-listed asymmetric algorithm (ES256 by
default, never `none` or HMAC). It must match exactly one issuer you registered, verify under that issuer's keys
only, name this server in `aud`, be fresh (bounded lifetime and clock skew), carry no `cnf`, and be used once (`jti`
replay cache in memory or Redis). Policy then matches the agent by issuer, tenant, workspace, agent id or claims,
never by issuer alone unless you say so explicitly. See the [security model](security.md).

## Status

wag-gateway follows an **individual, exploratory IETF draft**. Expect it to change as the draft does. What exists today:

| Piece | Status |
| --- | --- |
| WAG validator (importable Go package `wag`) | done, three independent security reviews |
| Token endpoint, policy, RFC 8414 metadata, JWKS | done |
| Own JWT backend (RFC 9068) | done |
| Vault / OpenBao (scoped token or SSH certificate) | done |
| Microsoft Entra ID (app identity; Entra Agent ID experimental) | done |
| Keycloak / Ory Hydra / any RFC 7523 server | done |
| Conformance suite runnable against any server | done |
| `wag` command-line tool | done |
| [In-browser decoder](decoder.md) | done |

## Who does it better

- If you already run **ToolHive** on Kubernetes, its embedded authorization server validates WAGs well; it issues
  only its own tokens and is tied to its operator.
- **Keycloak 26.6+** supports the jwt-bearer grant, but only for confidential clients, so agents cannot present a WAG
  to it directly. wag-gateway can sit in front of it.
- **Ory Hydra** trusts static keys per issuer for jwt-bearer; it cannot follow a platform's key rotation by itself.
- **Microsoft Entra ID** cannot accept WAGs at all today.

If one of those fits, use it. wag-gateway exists for the gap between them.
