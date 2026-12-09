# Integration examples

One folder per service. Each runnable example is a small Docker Compose stack: wag-gateway plus the real service,
a `gateway.yaml` with only what that integration needs, and a `run.sh` that plays the agent and checks every step.

| Example | What happens | Runs locally |
| --- | --- | --- |
| [vault](vault/) | Grant → Vault token (JWT auth, per-agent identity) → reads a secret, cannot write it | yes |
| [openbao](openbao/) | The same with OpenBao | yes |
| [ssh-certs](ssh-certs/) | Grant → SSH certificate from Vault's CA → logs into an OpenSSH server | yes |
| [keycloak](keycloak/) | Grant or ID-JAG → Keycloak token for the user linked to the agent or person (JWT authorization grant) | yes |
| [hydra](hydra/) | Grant or ID-JAG → Ory Hydra token whose subject is the agent or person (jwt-bearer grant) | yes |
| [mcp-server](mcp-server/) | Grant → gateway-signed access token → calls a protected MCP-style server | yes |
| [aws](aws/) | Grant → STS AssumeRoleWithWebIdentity → temporary credentials (`credential_process` format) | yes, **STS emulated by moto** (no trust evaluation) |
| [kubernetes](kubernetes/) | Grant → gateway token → real kube-apiserver authenticates the agent, RBAC decides | yes |
| [gcp](gcp/) | Google Cloud Workload Identity Federation, impersonation and direct | no: needs a real project |
| [entra](entra/) | Microsoft Entra ID, app mode and Agent ID mode | no: needs a real tenant |

[`config.yaml`](config.yaml) is a fuller single-file configuration with every backend.

## What is real and what is not

The services (Vault 1.21, OpenBao 2.5, OpenSSH, Keycloak 26.6, Hydra v26.2, kube-apiserver 1.34, the gateway) are
the real software, in dev mode. The exception is AWS: STS and IAM are emulated by moto, which doesn't check the web
identity token or the trust policy. The **grants are not from Anthropic**: they come from `wag mint`, wag-gateway's mock issuer, which signs
grants in the format Anthropic documents for Claude Managed Agents, with a key derived from the seed `demo`. Pointing
a registration at a real issuer is a config change (see the [Claude Managed Agents guide](../docs/guides/claude-managed-agents.md)).

Everything uses plain HTTP on localhost and `insecure_dev: true`. Don't copy those parts to production.

## Running one

You need Docker (with Compose) and Go 1.26+, which builds the `wag` CLI the scripts use. You also need `curl`,
`jq` and `ssh`.

```sh
cd examples
./common/setup.sh                 # once: builds common/bin/wag and the mock issuer's JWK Set
cd vault
docker compose up -d
./run.sh                          # prints each step and its result; ends with PASS
docker compose down -v
```

The examples all use port 8080 for the gateway, so run one at a time. `./test-all.sh` runs them all in turn; CI runs it
on every pull request against an image built from the branch (`WAG_IMAGE=...`).

To play the agent by hand, source the helpers in an example folder:

```sh
. ../common/agent-env.sh
mint_grant                        # a fresh grant for the example agent -> grant.jwt
wag decode < grant.jwt            # what's inside
get_token <resource>              # presents it at the gateway -> token.txt
claims                            # the token's payload
mint_grant -offset -10m           # an expired one; also -aud, -lifetime, -seed attacker, ...
tamper workspace=wrkspc_prod      # edit a claim, keeping the now-invalid signature
```
