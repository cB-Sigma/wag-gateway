# wag-gateway

**Accept AI agents' Workload Authorization Grants (WAG) in front of the identity you already run.**

wag-gateway is a small, self-hosted OAuth authorization server. AI-agent platforms such as Claude Managed Agents and
Claude Tag give every agent a short-lived signed JWT, a **Workload Authorization Grant (WAG)**
([draft-carleton-workload-authz-grant](https://datatracker.ietf.org/doc/html/draft-carleton-workload-authz-grant)).
The agent presents it at an OAuth token endpoint. wag-gateway is that token endpoint: it checks the grant, applies
your policy, and returns a token from a backend you choose.

![wag-gateway architecture. At the top, managed: agent platforms (Claude Managed Agents, Claude Tag, Defakto or your own) sign a grant (WAG) naming one agent, and the company sign-in (Okta, Entra ID or your own), where Alice signs in once, signs a grant (ID-JAG) naming her and the app. Highlighted path: the app desk-agent, acting for Alice, gets that signed ID (1) and presents it to wag-gateway, then an SSH public key (2); the gateway asks HashiCorp Vault for a credential (3), gets an SSH certificate and hands it back (4); the app uses it on your SSH servers, which trust the Vault/OpenBao SSH CA (5). The AI agent triage-bot, working on its own, does the same with its WAG. The gateway fetches the issuers' public keys. Self-hosted: wag-gateway (agent grants, person grants, client authentication, your rules, replay protection, audit log, own signed tokens, SSH certificates, cloud credentials, conformance suite; it never forwards the grant, every credential is short-lived, your policy engine can only narrow your rules, it fails closed on any error, and it logs which agent, or which person via which app); on the left the systems it asks: your policy engine (OPA, Cedar… via AuthZEN), asked allowed? and answering yes or no, then HashiCorp Vault, OpenBao, Keycloak and Ory Hydra; on the right your servers and APIs: SSH servers, and MCP servers, Kubernetes and APIs, which fetch the gateway's public keys to check its tokens. At the bottom, managed: Microsoft Entra ID (Entra token through the gateway's federated credential), AWS IAM (temporary credentials from STS for a web identity token it signs) and Google Cloud (a short-lived token through Workload Identity Federation for a JWT it signs).](media/architecture.png)

[How it works, step by step](how-it-works.md).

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
