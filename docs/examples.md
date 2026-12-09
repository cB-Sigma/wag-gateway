# Integration examples

The repository's [`examples/`](https://github.com/cB-Sigma/wag-gateway/tree/main/examples) folder has one runnable
integration per service. Each is a Docker Compose stack: the gateway plus the real service, a `gateway.yaml` with
only what that integration needs, and a `run.sh` that plays the agent and checks every step. CI runs all of them on
every pull request. The [demo videos](demos.md) walk through three of them.

| Example | What happens |
| --- | --- |
| [vault](https://github.com/cB-Sigma/wag-gateway/tree/main/examples/vault) | Grant → Vault token through JWT auth, with a per-agent identity. It reads a secret; Vault refuses a write. |
| [openbao](https://github.com/cB-Sigma/wag-gateway/tree/main/examples/openbao) | The same with OpenBao. |
| [ssh-certs](https://github.com/cB-Sigma/wag-gateway/tree/main/examples/ssh-certs) | Grant → SSH certificate from Vault's CA → login to an OpenSSH server that trusts the CA. |
| [keycloak](https://github.com/cB-Sigma/wag-gateway/tree/main/examples/keycloak) | Grant or ID-JAG → Keycloak token for the user linked to the agent or person, through Keycloak's JWT authorization grant. |
| [hydra](https://github.com/cB-Sigma/wag-gateway/tree/main/examples/hydra) | Grant or ID-JAG → Ory Hydra token whose subject is the agent or person, through the jwt-bearer grant. |
| [mcp-server](https://github.com/cB-Sigma/wag-gateway/tree/main/examples/mcp-server) | Grant → gateway-signed access token → call to a protected MCP-style server. |
| [aws](https://github.com/cB-Sigma/wag-gateway/tree/main/examples/aws) | Grant → STS AssumeRoleWithWebIdentity → temporary credentials. STS is **emulated by moto**, which doesn't check the token or the trust policy. |
| [kubernetes](https://github.com/cB-Sigma/wag-gateway/tree/main/examples/kubernetes) | Grant → gateway token → a real kube-apiserver authenticates the agent; RBAC decides. |
| [opa](https://github.com/cB-Sigma/wag-gateway/tree/main/examples/opa) | Grant → the gateway's policy allows, then Open Policy Agent decides; another agent is refused, and so is every request while OPA is down. |
| [gcp](https://github.com/cB-Sigma/wag-gateway/tree/main/examples/gcp) | Google Cloud Workload Identity Federation. Configuration only, because it needs a real project. |
| [entra](https://github.com/cB-Sigma/wag-gateway/tree/main/examples/entra) | Microsoft Entra ID in app mode and Agent ID mode. Configuration only, because it needs a real tenant. |

!!! note "Where the grants come from"
    The services are real (in dev mode). The grants are not from Anthropic: `wag mint`, wag-gateway's mock issuer,
    signs them in the format Anthropic documents for Claude Managed Agents. To use real grants, point a registration
    at the real issuer; see [Claude Managed Agents](guides/claude-managed-agents.md).

## Run one

You need Docker with Compose, Go 1.26 or later, `curl`, `jq` and `ssh`.

```sh
git clone https://github.com/cB-Sigma/wag-gateway && cd wag-gateway/examples
./common/setup.sh          # builds the wag CLI and the mock issuer's JWK Set
cd vault
docker compose up -d
./run.sh                   # each step and its result, then PASS
docker compose down -v
```

The examples use `ghcr.io/cb-sigma/wag-gateway:latest`. To try a local build instead, run `docker build -t wag-gateway:dev .` at the
repository root, then `export WAG_IMAGE=wag-gateway:dev`.