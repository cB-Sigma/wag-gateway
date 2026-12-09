# Keycloak / Ory Hydra

The `upstream` backend (aliases `keycloak`, `hydra`) makes the gateway a confidential client of another OAuth
authorization server. Agents cannot present a Workload Authorization Grant (WAG) to Keycloak or Hydra themselves:
Keycloak's jwt-bearer grant needs a confidential client, and Hydra trusts only static keys per issuer. The gateway
validates the WAG, applies policy, then **re-signs** a fresh assertion under its own, stable issuer.

```yaml
backends:
  - name: keycloak
    type: keycloak
    config:
      token_endpoint: https://kc.example.com/realms/agents/protocol/openid-connect/token
      grant: jwt_bearer             # or client_credentials (one shared identity)
      client_id: wag-gateway
      client_auth: client_secret_basic    # client_secret_post | private_key_jwt | none
      client_secret_file: /run/secrets/kc-client-secret
      assertion:
        audience: https://kc.example.com/realms/agents   # Keycloak: the realm issuer; Hydra: the token endpoint (default)
        lifetime: 60s
      send_resource: false
      # audience: my-api            # Keycloak's audience parameter
```

Re-signed assertion: `iss` = gateway issuer, `sub` = `<registration>:<agent sub>`, `aud` as configured, 60 s
lifetime, fresh `jti`, plus `wag_iss`, `wag_sub`, `wag_tenant`, `wag_workspace`, `wag_agent_id`,
`wag_registration`, `wag_policy`.

The scope sent upstream is the backend's `scope`, or else the scopes the policy granted. A policy can set its own
with `params.upstream_scope` (a space-separated scope string):

| Param | Meaning |
| --- | --- |
| `upstream_scope` | scope sent upstream for this policy, instead of `scope` or the granted scopes. Required for people. |

## Keycloak (26.x)

Keycloak 26.6 supports the JWT authorization grant without feature flags. A working realm is in
[examples/keycloak](https://github.com/cB-Sigma/wag-gateway/tree/main/examples/keycloak).

1. Add an identity provider of type `jwt-authorization-grant` for the gateway. Set `issuer` to the gateway's `issuer`,
   `jwksUrl` to `https://wag.example.com/jwks.json`, `useJwksUrl` to `true` and `jwtAuthorizationGrantEnabled` to
   `true`.
2. Create a confidential client `wag-gateway` with the attributes `oauth2.jwt.authorization.grant.enabled = true` and
   `oauth2.jwt.authorization.grant.idp = <the identity provider's alias>`.
3. Link a user to the identity provider for each agent that may get tokens, with the federated `userId` set to the
   assertion's `sub` (`<registration>:<agent sub>`). Keycloak refuses agents without a linked user. People are linked
   the same way (see [For people](#for-people-id-jag)).
4. Set `assertion.audience` to the realm's issuer, for example `https://kc.example.com/realms/agents`.

## Ory Hydra

A working setup is in [examples/hydra](https://github.com/cB-Sigma/wag-gateway/tree/main/examples/hydra).

1. Create a client with grant type `urn:ietf:params:oauth:grant-type:jwt-bearer` and the auth method you chose
   (`private_key_jwt` with the gateway's JWKS avoids a shared secret).
2. Add a trust relationship for the gateway's issuer and current public key
   (`POST /admin/trust/grants/jwt-bearer/issuers`) for each subject that may get tokens: `subject` set to the
   assertion's `sub` (`<registration>:<agent sub>`, or `person@<identity provider>:<user>` for a person), the allowed
   `scope` and an `expires_at`. Repeat when you rotate the gateway's key.

Avoid `allow_any_subject: true`. Hydra then issues a token for any subject the gateway's key signs, so every agent and
every person the gateway admits, under any policy that uses this backend, gets a Hydra token, and Hydra no longer
decides who it knows. Ory's own guide warns that it "gives the issuer the ability to impersonate any user". Use it only
if the gateway's policies alone should decide, and never when Hydra also serves other users whose subjects the
gateway could assert. Hydra's `sub` is the assertion's `sub`; its `client_id` is the gateway's client.

Set the upstream client's token lifespan to at most the policy's `token_ttl`; longer tokens are refused unless you set
`accept_downstream_lifetime: true` (then they are passed through up to `max_downstream_token_ttl`, default 2h, and
logged). Non-Bearer token types are refused. No `jwt`-backend policy may list the upstream's assertion audience or
token endpoint as a resource.

## For people (ID-JAG)

With `grant: jwt_bearer`, the backend also serves policies for people ([People (ID-JAG)](../guides/id-jag.md)): a
client acting for a person, the person linked to a local user. `client_credentials` does not (it would give every
person one shared identity), and the configuration check refuses a policy for people on it.

A policy for people must set `params.upstream_scope`. A person's scope upstream is never the backend's `scope` or
the agents' granted scopes, and the configuration check refuses a policy for people without it.

```yaml
policies:
  - name: keycloak-people
    identity_provider: corp
    match: {users: [alice], clients: [desk-agent]}
    resources: [https://api.example.com]
    scopes: {allowed: [profile], default: [profile]}
    backend: keycloak
    token_ttl: 5m
    params:
      upstream_scope: profile
```

The re-signed assertion for a person:

- `sub` = `person@<identity provider>:<user>`, for example `person@corp:alice`: the gateway's identity provider name
  and the local user name. `@` can't appear in a registration, identity provider or user name, so it can never equal
  an agent's `<registration>:<agent sub>` (whose part before the first `:` is a registration name).
- `subject_type: person`, `client_id` and `act.sub` = the client acting for the person, `idjag_identity_provider`,
  `idjag_iss`, `idjag_sub` (the person's subject at their identity provider), `idjag_tenant` (multi-tenant identity
  providers), `idjag_user`, `idjag_policy`, `idjag_resource`, `idjag_email_link` (an opaque id, when the person was
  linked by email), and `scope` = `upstream_scope`.
- The same `iss`, `aud`, lifetime (`assertion.lifetime`, at most 5m) and fresh `jti` as an agent's. Agents' assertions
  are unchanged.

The token's lifetime is capped as for agents: the gateway refuses an upstream token that outlives the policy's
`token_ttl` unless `accept_downstream_lifetime` is set. The gateway's audit log names the person and the client
(`person alice via client desk-agent`). Neither Keycloak's nor Hydra's token carries the acting client: their
`azp`/`client_id` is the gateway's client, so the client is recorded in the assertion and in the gateway's log.

### Keycloak

Keycloak resolves the assertion's `sub` to a Keycloak user only through a **federated identity link**: the user must
already be linked to the gateway's identity provider, with the link's `userId` set to `person@<identity
provider>:<user>`. Keycloak's JWT authorization grant documentation requires that link and describes no other way
(it doesn't describe finding the user with identity-provider mappers), so create the link beforehand. Keycloak refuses a person
with no link (the gateway returns `invalid_grant`, "the downstream identity system refused this person"); the
[example](https://github.com/cB-Sigma/wag-gateway/tree/main/examples/keycloak) checks this. Link people in the admin
console (Users → the user → Identity provider links), with the admin API
(`POST /admin/realms/<realm>/users/<id>/federated-identity/<alias>` with `userId` and `userName`), or in a realm import
(`federatedIdentities`, as in [examples/keycloak](https://github.com/cB-Sigma/wag-gateway/tree/main/examples/keycloak)).
A person may be linked to the same Keycloak user as their own browser login.

The link is per gateway identity provider: if a local user may come through two of them, link both subjects, or only
the one you want Keycloak to accept. To tell people from agents in Keycloak, a `jwt-claim-enforcer` client policy can
require `subject_type`, and `downscope-assertion-grant-enforcer` keeps the requested scope within the assertion's
`scope`. Turn on the identity provider's "Limit access token expiration" if tokens should not outlive the assertion.

### Ory Hydra

Hydra issues a token whose `sub` is the assertion's `sub` (`person@corp:alice`) when it has a trust relationship for
the gateway's issuer, key and that subject, with `upstream_scope` within its `scope`. Add one per person
(`subject: person@<identity provider>:<user>`); a person without one is refused (`invalid_grant`). Don't use
`allow_any_subject` (see [Ory Hydra](#ory-hydra)): with it, every person a policy admits gets a Hydra token, whatever
Hydra's own trust list says.
