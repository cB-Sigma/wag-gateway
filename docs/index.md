# wag-gateway

**Accept AI agents' Workload Authorization Grants (WAG) in front of the identity you already run.**

wag-gateway is a small, self-hosted OAuth authorization server. AI-agent platforms such as Claude Managed Agents and
Claude Tag give every agent a short-lived signed JWT, a **Workload Authorization Grant (WAG)**
([draft-carleton-workload-authz-grant](https://datatracker.ietf.org/doc/html/draft-carleton-workload-authz-grant)).
The agent presents it at an OAuth token endpoint. wag-gateway is that token endpoint: it checks the grant, applies
your policy, and returns a token from a backend you choose.

![An AI agent, working on its own or acting for a signed-in person, gets a signed ID that lasts minutes from its platform or identity provider (Claude, Okta, Entra or your own) and shows it to wag-gateway, which runs in your network. The gateway checks the ID is genuine and not reused, applies your rules about which agent or person may get what, gets a short-lived credential from your system and logs who got what. The agent gets an SSH certificate (Vault or OpenBao), AWS or Google Cloud credentials, a token for your MCP servers and APIs, or a Keycloak or Entra token, and uses it with your servers and APIs; it is short-lived. Without it, long-lived API keys are copied into every agent; with it, there are no long-lived keys anywhere, and every credential is short-lived and tied to one agent or person.](media/overview.png)

It is used in two ways:

![An agent working on its own: its platform (Claude Managed Agents, Claude Tag or yours) gives it a signed ID that lasts minutes; it shows the ID to wag-gateway, which checks it is genuine and not reused and that your rules allow this agent, logs it, and hands it a credential such as AWS credentials or an MCP server token, used with your servers and short-lived.](media/flow-agent.png)

![An agent working for a person: Alice signs in once to Okta, Entra or your identity provider, which gives the app a signed note naming her; the app shows the note and proves which app it is; wag-gateway checks the note and the app, that Alice is on your list and that your rules allow Alice with this app, logs 'alice via desk-agent', and hands it a credential such as an SSH certificate for Alice's own login only.](media/flow-person.png)

[How it works, step by step, with the detailed diagram](how-it-works.md).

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

**WAG is live in Claude today**: a public beta in Claude Tag and a private beta in Claude Managed Agents (by request,
<https://claude.com/form/workload-authorization-grants>). It is described in an individual Internet-Draft at the IETF,
[draft-carleton-workload-authz-grant](https://datatracker.ietf.org/doc/html/draft-carleton-workload-authz-grant), co-authored by people from Anthropic, OpenAI, Okta, Ping Identity
and Defakto ([Anthropic's announcement](https://claude.com/resources/articles/workload-authorization-grant)). The draft itself says it has no formal standing in the IETF.

WAGs come from agent platforms such as Claude Managed Agents and Claude Tag, and from agentic identity providers such as
Defakto, which supports WAG today ([source](https://claude.com/resources/articles/workload-authorization-grant)). Whether an issuer attests the workload before it signs is that issuer's
choice; WAG itself doesn't require it. wag-gateway accepts grants from any issuer you register.

**Compatibility.** wag-gateway follows what Anthropic's implementation actually sends (for example `aud` as a
one-element array), treats Claude Tag's token format as an opt-in profile, and is tested against the shared
[oauth-wag](https://github.com/cB-Sigma/oauth-wag) test vectors, which are updated if the draft changes.

What exists today:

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
| [Integration examples](examples.md) for Vault, OpenBao, SSH, Keycloak, Hydra, MCP (run in CI), Entra (config) | done |
| [Demo videos](demos.md) | done |
| [Federation](federation.md): AWS (STS), Google Cloud (Workload Identity Federation), Kubernetes | done |

## Who does it better

- If you already run **ToolHive** on Kubernetes, its embedded authorization server validates WAGs well; it issues
  only its own tokens and is tied to its operator.
- **Keycloak 26.6+** supports the jwt-bearer grant, but only for confidential clients, so agents cannot present a WAG
  to it directly. wag-gateway can sit in front of it.
- **Ory Hydra** trusts static keys per issuer for jwt-bearer; it cannot follow a platform's key rotation by itself.
- **Microsoft Entra ID** cannot accept WAGs at all today.

If one of those fits, use it. wag-gateway exists for the gap between them.
