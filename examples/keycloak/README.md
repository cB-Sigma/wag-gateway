# Keycloak

An agent, or a client acting for a person (ID-JAG), gets a **Keycloak access token for the Keycloak user linked to
it**. The gateway uses Keycloak's
JWT authorization grant (RFC 7523), so Keycloak knows which agent is calling, not just that the gateway is.

```
agent ──grant──▶ wag-gateway ──re-signed assertion (iss = gateway, sub = demo:<agent>)──▶ Keycloak /token
                                                    Keycloak: identity provider "wag-gateway" → linked user ──▶ token ──▶ agent
```

Agents can't present a WAG to Keycloak directly. Keycloak's grant needs a confidential client, and its identity
provider trusts one stable issuer. So the gateway validates the WAG and applies the `keycloak-api` policy. It then
re-signs a 60-second assertion under its own issuer and authenticates as the `wag-gateway` client.

## Run

```sh
../common/setup.sh            # once
docker compose up -d          # Keycloak takes ~20 s to start; run.sh waits
./run.sh
docker compose down -v
```

`run.sh` checks:
1. A token issued by `http://localhost:8180/realms/agents` to `agent_011demo`.
2. An agent with no linked Keycloak user is refused.
3. A replayed grant is refused.
4. People (ID-JAG): the client `desk-agent`, acting for `alice` with an ID-JAG from the mock identity provider, gets a
   Keycloak token for the Keycloak user `alice`. The same ID-JAG again, or without client authentication, is refused.
5. `bob` is linked at the gateway but has no Keycloak link: Keycloak refuses him.

## The Keycloak side ([`realm.json`](realm.json))

Keycloak 26.6 has this built in. Nothing is enabled with feature flags.

- **Identity provider** of type `jwt-authorization-grant` (alias `wag-gateway`): `issuer` is the gateway's issuer,
  `jwksUrl` is the gateway's `/jwks.json`, and `jwtAuthorizationGrantEnabled` is `true`.
- **Client** `wag-gateway`: confidential, with the attributes `oauth2.jwt.authorization.grant.enabled = true` and
  `oauth2.jwt.authorization.grant.idp = wag-gateway`.
- **User per agent**, linked to the identity provider with `userId` set to the assertion's `sub`:
  `<registration>:<agent sub>`. Agents without a linked user get no token. Linking users is how you decide which
  agents Keycloak knows about.
- **People** are linked the same way, with `userId` = `person@<identity provider>:<user>`: `alice` is linked as
  `person@corp:alice`; `bob` exists but has no link, so Keycloak refuses him. The gateway's `keycloak-people` policy
  sets `params.upstream_scope` (required for people) and the client `desk-agent` authenticates with
  `client_secret_basic` (a random secret that `../common/setup.sh` writes to `../common/desk-agent-secret`; not committed). The identity provider is a mock:
  `wag mint-idjag` signs its ID-JAGs, with keys from `../common/setup.sh`.
- The client's default scopes are `basic` and `profile`. The policy allows `profile`, so the gateway doesn't warn
  about scopes it didn't grant. Keycloak adds default client scopes (those with "Include in token scope" on, such as
  `profile` or `email`) to every token. A policy with `upstream_scope` refuses a token with a scope it didn't request,
  so in your own realm either make such scopes optional on the gateway's client (recommended), or list them in the
  backend's `extra_scopes_allowed`, knowing every token, for people too, will carry them. Here the people policy
  requests `profile` itself, so neither is needed.

`client_credentials` (one shared identity for every agent) also works: set `grant: client_credentials` and enable
service accounts on the client. See [docs/backends/upstream.md](../../docs/backends/upstream.md).
