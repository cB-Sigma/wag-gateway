# Keycloak and Ory Hydra

Agents, and clients acting for people, get a **token from Keycloak or Ory Hydra** for the user (Keycloak) or subject
(Hydra) linked to them. Neither can accept a WAG itself: the gateway validates the grant and policy, then re-signs a
fresh assertion under its own issuer and uses the jwt-bearer grant as a confidential client. Reference:
[Keycloak / Ory Hydra backend](../backends/upstream.md).

The assertion's `sub` is `<registration>:<agent sub>` for an agent and `person@<identity provider>:<user>` for a
person; Keycloak and Hydra issue a token only for subjects you have linked or trusted.

## Keycloak

### Configuration

```yaml
issuer: https://wag.example.com
listen: ":8080"

signing:
  key_file: /run/secrets/wag-signing-key.pem

issuers:
  - name: acme
    issuer: https://identity.anthropic.com/issuers/iss_abcdefghijklmnopqrstuv
    keys: {discovery: true}

backends:
  - name: default
    type: jwt
  - name: keycloak
    type: keycloak
    config:
      token_endpoint: https://kc.example.com/realms/agents/protocol/openid-connect/token
      grant: jwt_bearer
      client_id: wag-gateway
      client_auth: client_secret_basic
      client_secret_file: /run/secrets/kc-client-secret
      assertion:
        audience: https://kc.example.com/realms/agents     # the realm's issuer

policies:
  - name: keycloak-api
    issuer: acme
    match: {workspace: [wrkspc_01JwQvzr7rXLA5AGx3HKfFUJ]}
    resources: [https://api.example.com]                  # an API that trusts the realm
    scopes: {allowed: [profile], default: [profile]}
    backend: keycloak
    token_ttl: 5m

  - name: keycloak-people
    identity_provider: corp
    match: {users: [alice], clients: [desk-agent]}
    resources: [https://api.example.com]
    scopes: {allowed: [profile], default: [profile]}
    backend: keycloak
    token_ttl: 5m
    params:
      upstream_scope: profile                             # required for people

identity_providers:
  - name: corp
    issuer: https://acme.okta.com
    keys: {discovery: true}
clients:
  - client_id: desk-agent
    auth_method: client_secret_basic
    secret_file: /run/secrets/desk-agent
users:
  - name: alice
    links: [{identity_provider: corp, subject: 00u1a2b3c4d5e6f7}]
```

### Set up Keycloak (26.6 or later)

1. An identity provider of type `jwt-authorization-grant` for the gateway: `issuer` = `https://wag.example.com`,
   `jwksUrl` = `https://wag.example.com/jwks.json`, `useJwksUrl` = `true`, `jwtAuthorizationGrantEnabled` = `true`.
2. A confidential client `wag-gateway` with `oauth2.jwt.authorization.grant.enabled = true` and
   `oauth2.jwt.authorization.grant.idp = <the identity provider's alias>`; its secret goes in
   `/run/secrets/kc-client-secret`.
3. For each agent and person, a Keycloak user **linked** to that identity provider with the federated `userId` set to
   the assertion's `sub`: `acme:<agent sub>` or `person@corp:alice` (Users → the user → Identity provider links, the
   admin API, or `federatedIdentities` in a realm import).
4. Make the client's default client scopes (`profile`, `email`, ...) **optional**, or list them in
   `extra_scopes_allowed`: otherwise Keycloak adds scopes the gateway didn't ask for and the gateway refuses the token.
5. Keep the client's access token lifespan at most the policies' `token_ttl` (or set
   `accept_downstream_lifetime: true`).

A working realm is [examples/keycloak/realm.json](https://github.com/cB-Sigma/wag-gateway/blob/main/examples/keycloak/realm.json).

## Ory Hydra

### Configuration

The same as Keycloak's, with this backend (and `backend: hydra` on the policies):

```yaml
# fragment: the backend entry; the rest as in the Keycloak configuration above
backends:
  - name: hydra
    type: hydra
    config:
      token_endpoint: https://hydra.example.com/oauth2/token
      grant: jwt_bearer
      client_id: wag-gateway
      client_secret_file: /run/secrets/hydra-client-secret
      # assertion.audience defaults to the token endpoint, which is what Hydra expects
```

### Set up Hydra

1. A client `wag-gateway` with grant type `urn:ietf:params:oauth:grant-type:jwt-bearer` and
   `client_secret_basic` (or `private_key_jwt` with the gateway's JWKS, avoiding a shared secret).
2. A trust relationship per subject (`POST /admin/trust/grants/jwt-bearer/issuers`) with the gateway's issuer, its
   **current public key**, the subject (`acme:<agent sub>` or `person@corp:alice`), the allowed `scope` and an
   `expires_at`. Repeat when you rotate the gateway's key. Don't use `allow_any_subject`: Hydra would then issue a
   token for any subject the gateway's key signs.

```sh
curl -s https://wag.example.com/jwks.json | jq -c '.keys[0]' | while read -r jwk; do
  jq -n --argjson jwk "$jwk" '{issuer: "https://wag.example.com", jwk: $jwk, subject: "person@corp:alice",
    scope: ["profile"], expires_at: "2027-12-31T00:00:00Z"}' |
  curl -sf -X POST https://hydra-admin.example.com/admin/trust/grants/jwt-bearer/issuers \
    -H 'Content-Type: application/json' -d @-
done
```

## Test it

With a [stand-in issuer](index.md#stand-in-issuer) registered as `acme`, and the stand-in identity provider of
[ID-JAG with Okta](idjag-okta.md#test-it), on a staging gateway:

```sh
# an agent (link or trust acme:wimse://wip.example.com/issuers/test/agent/agent_1 first)
wag mint -seed staging -aud https://wag.example.com -claim workspace=wrkspc_01JwQvzr7rXLA5AGx3HKfFUJ |
  wag redeem -resource https://api.example.com https://wag.example.com/token

# alice, through desk-agent
wag mint-idjag -seed staging-idp -iss https://acme.okta.com -sub 00u1a2b3c4d5e6f7 -client-id desk-agent \
    -aud https://wag.example.com -resource https://api.example.com -scope profile |
  wag redeem -client-id desk-agent -client-secret-file /run/secrets/desk-agent https://wag.example.com/token
```

**Success:** `HTTP 200` with Keycloak's (or Hydra's) access token. Keycloak's names the linked user
(`preferred_username`); Hydra's `sub` is the assertion's subject. Neither carries the acting client (their
`azp`/`client_id` is the gateway's client): the client is in the gateway's audit log.

**Failure:**

| Answer | Cause |
| --- | --- |
| `invalid_grant`, "the downstream identity system refused this agent" (people: "...refused the token request") | the upstream answered 400, 401 or 403: no Keycloak link (or Hydra trust relationship) for this subject, the gateway's key isn't trusted (Hydra after a key rotation), or the gateway's client credentials are wrong |
| `server_error` | the upstream's token outlives `token_ttl`, isn't `Bearer`, or carries a scope that was neither requested nor in `extra_scopes_allowed` |
| `invalid_scope` | none of the granted scopes is within the policy's `upstream_scope` |
| `temporarily_unavailable` (503) | the upstream is unreachable or answers 5xx |

The [keycloak](https://github.com/cB-Sigma/wag-gateway/tree/main/examples/keycloak) and
[hydra](https://github.com/cB-Sigma/wag-gateway/tree/main/examples/hydra) examples run both agents and people against
real Keycloak 26.6 and Hydra v26.2 in CI, including a person Keycloak refuses because they aren't linked.
