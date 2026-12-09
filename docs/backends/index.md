# Backends

After a grant passes validation and policy, the matched rule's `backend` issues the token. Every backend gets only
the validated claims and the policy decision, never the raw Workload Authorization Grant (WAG).

| Backend | `type` | Token the agent gets | Per-agent identity downstream |
| --- | --- | --- | --- |
| [Own JWT](jwt.md) (default) | `jwt` | RFC 9068 JWT signed by the gateway, `aud` = resource | yes (`sub`, `wag` claims) |
| [Vault / OpenBao](vault.md) | `vault`, `openbao` | scoped Vault token | yes with JWT login; token metadata with AppRole |
| [SSH certificates](ssh.md) | `vault` in `ssh` mode | SSH user certificate via `POST /ssh/sign` | `key_id` = `wag:<registration>:<sub>` |
| [Microsoft Entra ID](entra.md) | `entra` | Entra access token | app mode: no (shared app); agent_id mode: yes |
| [Keycloak / Ory Hydra](upstream.md) | `upstream`, `keycloak`, `hydra` | the upstream server's token | yes with `jwt_bearer` |

Lifetimes: the gateway refuses a token that would outlive the policy's `token_ttl`, except where the downstream
system decides lifetimes itself (Entra, Keycloak, Hydra); those are passed through with their real `expires_in` and
logged.

Errors: a downstream refusal becomes `invalid_grant` ("the downstream identity system refused this agent"); an
outage becomes `temporarily_unavailable` with `Retry-After`. Downstream error details are only logged.
