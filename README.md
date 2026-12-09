# wag-gateway

**Accept AI agents' Workload Authorization Grants (WAG) in front of the identity you already run.**

[![CI](https://github.com/cB-Sigma/wag-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/cB-Sigma/wag-gateway/actions/workflows/ci.yml)
[![Docs](https://github.com/cB-Sigma/wag-gateway/actions/workflows/docs.yml/badge.svg)](https://cb-sigma.github.io/wag-gateway/)
[![Go Reference](https://pkg.go.dev/badge/github.com/cB-Sigma/wag-gateway/wag.svg)](https://pkg.go.dev/github.com/cB-Sigma/wag-gateway/wag)
[![License](https://img.shields.io/github/license/cB-Sigma/wag-gateway)](LICENSE)

AI-agent platforms such as Claude Managed Agents and Claude Tag give every agent a short-lived signed JWT, a
**Workload Authorization Grant (WAG)**, and the agent presents it at an OAuth token endpoint instead of holding a
secret. wag-gateway is a small, self-hosted OAuth authorization server that accepts those grants. It validates each
one, applies your policy per agent, and returns a token from what you already run: its own short-lived JWT, a scoped
Vault or OpenBao token, an SSH certificate, temporary AWS credentials, a Google Cloud token, a Microsoft Entra token,
or a Keycloak or Ory Hydra token. Kubernetes API servers can trust its tokens directly
([federation](https://cb-sigma.github.io/wag-gateway/federation/)).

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

It works standalone with safe defaults. Every integration only narrows access, and every failure refuses.

**People too.** The same token endpoint also accepts Identity Assertion JWT Authorization Grants (ID-JAG): an
enterprise identity provider such as Okta or Entra ID vouches that a client may act for a signed-in person
(MCP Enterprise-Managed Authorization). The client authenticates, the person must be linked to a local user, and the
token says who the person is and which client acts for them ([People (ID-JAG)](https://cb-sigma.github.io/wag-gateway/guides/id-jag/)).

<p align="center">
  <img src="docs/media/overview.png" width="900"
       alt="An AI agent, working on its own or acting for a signed-in person, gets a signed ID that lasts minutes from its platform or identity provider (Claude, Okta, Entra or your own) and shows it to wag-gateway, which runs in your network. The gateway checks the ID is genuine and not reused, applies your rules about which agent or person may get what, gets a short-lived credential from your system and logs who got what. The agent gets an SSH certificate (Vault or OpenBao), AWS or Google Cloud credentials, a token for your MCP servers and APIs, or a Keycloak or Entra token, and uses it with your servers and APIs; it is short-lived. Without it, long-lived API keys are copied into every agent; with it, there are no long-lived keys anywhere, and every credential is short-lived and tied to one agent or person.">
</p>

It is used in two ways:

<p align="center">
  <img src="docs/media/flow-agent.png" width="900" alt="An agent working on its own: its platform (Claude Managed Agents, Claude Tag or yours) gives it a signed ID that lasts minutes; it shows the ID to wag-gateway, which checks it is genuine and not reused and that your rules allow this agent, logs it, and hands it a credential such as AWS credentials or an MCP server token, used with your servers and short-lived.">
</p>
<p align="center">
  <img src="docs/media/flow-person.png" width="900" alt="An agent working for a person: Alice signs in once to Okta, Entra or your identity provider, which gives the app a signed note naming her; the app shows the note and proves which app it is; wag-gateway checks the note and the app, that Alice is on your list and that your rules allow Alice with this app, logs 'alice via desk-agent', and hands it a credential such as an SSH certificate for Alice's own login only.">
</p>

[How it works, step by step, with the detailed diagram](https://cb-sigma.github.io/wag-gateway/how-it-works/).

## What it does

- **Validates grants strictly**: `typ: oauth-wag+jwt`; allow-listed asymmetric algorithms (never `none` or HMAC);
  exactly one administrator-registered issuer (with a pinned tenant for shared issuers); keys only from that issuer's
  discovery document or JWKS, with rotation; `aud`, `exp`, `nbf`, `iat`, bounded lifetime and skew; no `cnf`;
  `aud_tenant`; single use by `jti` (memory or Redis).
- **Policy per agent, not per issuer**: match by workspace, agent id, subject, `aud_tenant` or any claim; per resource
  and scope. Issuer-wide rules need an explicit `all_agents: true`.
- **Backends**: [own RFC 9068 JWT](https://cb-sigma.github.io/wag-gateway/backends/jwt/) (default),
  [Vault / OpenBao](https://cb-sigma.github.io/wag-gateway/backends/vault/),
  [SSH certificates](https://cb-sigma.github.io/wag-gateway/backends/ssh/) via `POST /ssh/sign`,
  [Microsoft Entra ID](https://cb-sigma.github.io/wag-gateway/backends/entra/) (shared app identity, or per-agent
  Entra Agent ID, experimental), [Keycloak / Ory Hydra](https://cb-sigma.github.io/wag-gateway/backends/upstream/).
  The raw grant is never forwarded.
- **Metadata**: RFC 8414 with `urn:ietf:params:oauth:grant-profile:wag`, OpenID discovery and JWKS, and an RFC 9728
  helper for MCP servers in Go.
- **Claude Tag** as an explicit compatibility profile (shared issuer, tenant pin, 10-minute tokens).
- **A conformance suite** (`wag-conformance`) you can run against any authorization server, and an importable Go
  validator (`github.com/cB-Sigma/wag-gateway/wag`).
- **An [in-browser decoder](https://cb-sigma.github.io/wag-gateway/decoder/)**: the same validator compiled to
  WebAssembly; the token never leaves the page.
- **The `wag` tool**: decode a grant and flag every rule it breaks, verify it against the real issuer, mint test
  grants, redeem one at any token endpoint, lint authorization server and MCP metadata, run the conformance suite.

## Quick start

```sh
make build
./bin/wag-gateway keygen > signing.pem
./bin/wag-gateway check -config examples/config.yaml
./bin/wag-gateway serve -config examples/config.yaml
```

Or download a [release](https://github.com/cB-Sigma/wag-gateway/releases) binary, or run the container `ghcr.io/cb-sigma/wag-gateway:v0.1.0` (distroless, non-root, with build provenance). The
[quick start](https://cb-sigma.github.io/wag-gateway/quickstart/) walks through a full local run with the mock issuer.

## Integration examples

[`examples/`](examples/) has a runnable Docker Compose stack per service. Each stack runs the real software, and a
script plays the agent and checks every step:

| Service | What the agent ends up with |
| --- | --- |
| [Vault](examples/vault/) / [OpenBao](examples/openbao/) | A token named after the agent, with only its workspace's policy |
| [SSH](examples/ssh-certs/) | A certificate from Vault's CA, then a real login to OpenSSH |
| [Keycloak](examples/keycloak/) | A token for the Keycloak user linked to the agent (JWT authorization grant) |
| [Ory Hydra](examples/hydra/) | A token whose subject is the agent (jwt-bearer grant) |
| [MCP server](examples/mcp-server/) | A gateway-signed token that a protected MCP-style server accepts |
| [AWS](examples/aws/) | Temporary credentials from STS (emulated by moto, which doesn't check trust) |
| [Kubernetes](examples/kubernetes/) | A token a real kube-apiserver authenticates; RBAC decides |
| [Google Cloud](examples/gcp/) | Configuration only: it needs a real project |
| [Entra ID](examples/entra/) | Configuration only: it needs a real tenant |

CI runs all of them on every pull request. Three narrated [demo videos](https://cb-sigma.github.io/wag-gateway/demos/) walk through them. In the examples, the grants come from wag-gateway's mock issuer in Anthropic's
documented format, not from Anthropic.

## What is missing, and who does it better

Be clear-eyed before you adopt it:

- **The standard is still moving.** WAG is in beta in Claude and described in an individual Internet-Draft; details may change, and
  wag-gateway will follow (see Compatibility above).
- **Bearer only.** Proof of possession is unspecified; grants with `cnf` are refused.
- **No admin UI or API.** Issuers and policies live in a YAML file; a change needs a restart.
- **No RS256 access tokens** (ES256 and EdDSA only).
- **Entra Agent ID support follows a preview product** and is marked experimental.
- **Young.** v0.1.0 is the first release; expect configuration details to change before 1.0.

Alternatives:

- **[ToolHive](https://github.com/stacklok/toolhive)**: if you run its Kubernetes operator, its embedded authorization
  server validates WAGs well. It issues only its own tokens.
- **Keycloak 26.6+** supports the jwt-bearer grant, but only for confidential clients, so agents cannot present a WAG
  to it directly. wag-gateway can front it.
- **Ory Hydra** trusts static keys per issuer for jwt-bearer and cannot follow a platform's key rotation. wag-gateway
  can front it.
- **Microsoft Entra ID** cannot accept WAGs at all today. wag-gateway can front it.
- **[oauth-wag](https://github.com/cB-Sigma/oauth-wag)**: WAG libraries for Python, TypeScript and Rust, if you want to
  accept grants inside your own server instead of running a gateway.

## Documentation

**<https://cb-sigma.github.io/wag-gateway/>**: what a WAG is, the quick start, every configuration setting, Claude
Managed Agents, Claude Tag and MCP setup, each backend, the security model and the conformance suite. The same pages
are in [docs/](docs/); the design and its decision log are in [docs/design.md](docs/design.md).

## Security

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md). The validator, key fetching, replay
cache, token endpoint, policy and every backend were reviewed independently; findings and fixes are in the pull
requests.

## License

Apache License 2.0. See [LICENSE](LICENSE).
