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
A client holding a person's Microsoft Entra access token can also exchange it (RFC 8693) for an Entra on-behalf-of
token or any other token for people ([People signed in with Entra](https://cb-sigma.github.io/wag-gateway/guides/entra-obo/);
tested against a fake Entra only).

<p align="center">
  <img src="docs/media/architecture.png" width="960"
       alt="wag-gateway trades an agent's signed ID for a short-lived credential from the systems you already run, with no stored keys. Two lanes read left to right in five numbered steps and end on the right, where the credential is used. Teal, Workload Authorization Grant (WAG), the agent acts as itself: 1, an agent platform (Claude, Defakto or your own) gives your agent a signed ID; 2, your agent presents the ID to wag-gateway; 3, the gateway asks your system; 4, it hands your agent a short-lived credential; 5, your agent uses it at MCP servers, APIs, Kubernetes, SSH, your apps and your cloud, top right. Orange, Identity Assertion JWT Authorization Grant (ID-JAG), the agent acts for a signed-in person: 1, your identity provider (Okta, Entra ID or your own), where the person signs in once, gives your agent or app a signed ID naming the person; 2, your agent or app presents the ID and proves which app it is; 3, the gateway asks your system; 4, it hands back a short-lived credential; 5, your agent or app uses it at SSH servers, which trust the Vault/OpenBao CA, or at your apps, which check the token, bottom right. Grey, step 3, shared by both lanes: the gateway asks your system. Tags show which grant each credential source supports: HashiCorp Vault or OpenBao (a token or an SSH certificate), WAG and ID-JAG; AWS or Google Cloud, WAG; Keycloak or Ory Hydra, WAG; Microsoft Entra ID, WAG; or the gateway signs its own token, WAG and ID-JAG. Inside the gateway: checks the ID, applies your rules (and your policy engine: OPA, Cedar… via AuthZEN), logs who got what. The gateway asks your policy engine &quot;allowed?&quot; and gets &quot;yes / no&quot;; the policy engine can only narrow your rules.">
</p>

[How it works, step by step](https://cb-sigma.github.io/wag-gateway/how-it-works/).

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

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/cB-Sigma/wag-gateway/main/scripts/install.sh | sh   # Linux, macOS
docker pull ghcr.io/cb-sigma/wag-gateway:latest                                                  # container
go install github.com/cB-Sigma/wag-gateway/cmd/...@latest                                        # Go 1.26+
```

The script installs `wag-gateway`, `wag` and `wag-conformance` from the
[latest release](https://github.com/cB-Sigma/wag-gateway/releases/latest) into `~/.local/bin`, after checking them
against the release's checksums. Release binaries (Linux, macOS, Windows; amd64 and arm64) and the distroless,
non-root image have build provenance. [Install](https://cb-sigma.github.io/wag-gateway/install/) covers downloading
by hand, verifying with `gh attestation verify`, Docker Compose and Windows. To build from source, see
[CONTRIBUTING.md](CONTRIBUTING.md).

## Quick start

A token in a few minutes, with the `wag` tool as a mock agent platform:

```sh
mkdir quickstart && cd quickstart
wag-gateway keygen > signing.pem
wag mint -seed quickstart -print-jwks > issuer-jwks.json
# write gateway.yaml as in the quick start guide, then:
wag-gateway serve -config gateway.yaml &
wag mint -seed quickstart -aud https://wag.example.com -claim workspace=wrkspc_demo |
  wag redeem -resource https://mcp.example.com/mcp http://127.0.0.1:8080/token
```

The [quick start](https://cb-sigma.github.io/wag-gateway/quickstart/) has the configuration and what to try next.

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

**<https://cb-sigma.github.io/wag-gateway/>**: what a WAG is, the quick start, which grant you need, a guide per
scenario (Claude Managed Agents, Claude Tag, ID-JAG, Vault, SSH, AWS, Google Cloud, Keycloak, Hydra, Entra, MCP,
Kubernetes, production), each backend, the configuration reference, troubleshooting, the security model and the
conformance suite. The same pages
are in [docs/](docs/); the design and its decision log are in [docs/design.md](docs/design.md).

## Security

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md). The validator, key fetching, replay
cache, token endpoint, policy and every backend were reviewed independently; findings and fixes are in the pull
requests.

## License

Apache License 2.0. See [LICENSE](LICENSE).
