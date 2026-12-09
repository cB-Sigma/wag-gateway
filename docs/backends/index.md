# Backends

After a grant passes validation and policy, the matched rule's `backend` issues the token. Every backend gets only
the validated claims and the policy decision, never the raw Workload Authorization Grant (WAG).

These pages are the reference for each backend. For a complete, tested set-up per scenario, see the
[guides](../guides/index.md); every `config` field is listed in the
[configuration reference](../reference/configuration.md#backend-configuration). All backends except Entra also
serve policies for people ([People (ID-JAG)](../guides/id-jag.md#backends)).

| Backend | `type` | Token the agent gets | Per-agent identity downstream |
| --- | --- | --- | --- |
| [Own JWT](jwt.md) (default) | `jwt` | RFC 9068 JWT signed by the gateway, `aud` = resource | yes (`sub`, `wag` claims) |
| [Vault / OpenBao](vault.md) | `vault`, `openbao` | scoped Vault token | yes with JWT login; token metadata with AppRole |
| [SSH certificates](ssh.md) | `vault` in `ssh` mode | SSH user certificate via `POST /ssh/sign` | `key_id` = `wag:<registration>:<sub>` |
| [Microsoft Entra ID](entra.md) | `entra` | Entra access token | app mode: no (shared app); agent_id mode: yes |
| [Keycloak / Ory Hydra](upstream.md) | `upstream`, `keycloak`, `hydra` | the upstream server's token | yes with `jwt_bearer` |
| [AWS](aws.md) | `aws` | temporary credentials (STS `AssumeRoleWithWebIdentity`), or the web identity token | yes: role session named after the agent, session tags |
| [Google Cloud](gcp.md) | `gcp` | access token via Workload Identity Federation, impersonating a service account or federated | yes: federated principal per agent |

[Kubernetes](../guides/kubernetes.md) needs no backend: the API server trusts the gateway's own tokens. How the pieces fit
together: [Federation](../federation.md).

Lifetimes: the gateway refuses a token that would outlive the policy's `token_ttl`, except where the downstream
system decides lifetimes itself (Entra, and Keycloak or Hydra with `accept_downstream_lifetime`); those are passed through with their real `expires_in` and
logged.

Errors: a downstream refusal becomes `invalid_grant` ("the downstream identity system refused this agent", or "...
refused the token request" for an ID-JAG); an
outage becomes `temporarily_unavailable` with `Retry-After`. Downstream error details are only logged.
