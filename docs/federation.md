# Federation

wag-gateway is a hub. On one side, AI-agent platforms and agentic identity providers issue **Workload Authorization
Grants**; you register each issuer once. On the other, the gateway is an **OpenID Connect issuer** that your systems
trust once. In between, policy decides which agent gets what.

<p align="center">
  <img src="../media/federation.png" width="900"
       alt="Grant issuers (Claude Managed Agents, Claude Tag, agentic identity providers) on the left send grants to wag-gateway, which checks issuer, tenant, signature, replay and policy, then signs per-agent tokens that Vault/OpenBao, Keycloak/Hydra, Entra ID, AWS IAM, Google Cloud and Kubernetes trust through its issuer, JWKS and discovery document">
</p>

## Inbound: many grant issuers

- **One registration per issuer** (and per tenant for shared issuers). Keys come only from that issuer's JWKS, and a
  grant must match exactly one registration.
- **Tenant pinning.** Claude Tag uses one issuer for every Slack workspace, so its registrations pin the `tenant` claim.
  The [Claude Tag profile](guides/claude-tag.md) is opt-in per registration.
- **Any WAG issuer**: agent platforms such as Claude Managed Agents and Claude Tag, and agentic identity providers such
  as Defakto. Whether an issuer attests the workload before signing is its choice; WAG doesn't require it.

## Outbound: one issuer everything trusts

The gateway publishes `/.well-known/openid-configuration` and `/jwks.json` under its issuer. Every downstream system
trusts that issuer once, and the gateway signs a fresh, short JWT per agent:

| System | How it trusts the gateway | What the agent gets | Page |
| --- | --- | --- | --- |
| MCP servers and APIs | JWKS of the issuer (RFC 9068 access tokens) | the gateway's access token | [Own JWT](backends/jwt.md) |
| Vault / OpenBao | JWT auth method (`jwks_url`) | a Vault token or an SSH certificate | [Vault](backends/vault.md) |
| Keycloak, Ory Hydra | JWT authorization grant identity provider / trust relationship | their access token | [Keycloak / Hydra](backends/upstream.md) |
| Microsoft Entra ID | federated identity credential | an Entra token | [Entra ID](backends/entra.md) |
| AWS IAM | OIDC identity provider + role trust policy | temporary credentials (STS) | [AWS](backends/aws.md) |
| Google Cloud | Workload Identity Federation OIDC provider | a federated or service account token | [Google Cloud](backends/gcp.md) |
| Kubernetes | structured authentication configuration | the gateway's access token, used directly | [Kubernetes](guides/kubernetes.md) |

Each per-agent JWT has the same shape:

- `iss`: the gateway;
- `sub`: `<registration>:<agent sub>`, so per-agent identity reaches the downstream system;
- `aud`: one per downstream system;
- plus claims naming the agent's workspace, agent ID, tenant, registration and the policy that admitted it.

Every downstream trust rule should condition on **audience and subject (or claims)**, never on the issuer alone.
Workspace and agent IDs come from each issuer and are not unique across registrations: if you register more than one
issuer, condition on `wag_registration` (or the `<registration>:` prefix of `sub`) as well. The
gateway refuses configurations where two kinds of backend share an audience, and refuses gateway access tokens for any
backend's audience.

Because the subject is per agent, downstream systems can grant and audit per agent: an AWS role session named after the
agent, a Kubernetes user, a Google principal, a Keycloak user linked to the agent.

The signing key must be ES256 for AWS, Google Cloud and Kubernetes: none of them accepts EdDSA.

## Out of scope: acting on behalf of someone else

A WAG says "this workload, acting for itself". The draft (draft-carleton-workload-authz-grant-02) puts access on behalf
of a user or another principal out of scope. It says the grant "is intended to compose with delegation mechanisms in
which the workload is the actor". Chaining (gateway to gateway, or across organisations) isn't addressed. An open,
non-normative proposal shows the WAG as the `actor_token` in an RFC 8693 token exchange:
[pcarleton/draft-carleton-workload-authz-grant#30](https://github.com/pcarleton/draft-carleton-workload-authz-grant/pull/30)
(see also [issue #13](https://github.com/pcarleton/draft-carleton-workload-authz-grant/issues/13) on accountability).

wag-gateway doesn't implement delegation, token exchange with actor tokens, or chaining. Its tokens name the agent and
nothing more.
