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

## Keycloak (26.x)

Keycloak 26.6 supports the JWT authorization grant without feature flags. A working realm is in
[examples/keycloak](https://github.com/cB-Sigma/wag-gateway/tree/main/examples/keycloak).

1. Add an identity provider of type `jwt-authorization-grant` for the gateway. Set `issuer` to the gateway's `issuer`,
   `jwksUrl` to `https://wag.example.com/jwks.json`, `useJwksUrl` to `true` and `jwtAuthorizationGrantEnabled` to
   `true`.
2. Create a confidential client `wag-gateway` with the attributes `oauth2.jwt.authorization.grant.enabled = true` and
   `oauth2.jwt.authorization.grant.idp = <the identity provider's alias>`.
3. Link a user to the identity provider for each agent that may get tokens, with the federated `userId` set to the
   assertion's `sub` (`<registration>:<agent sub>`). Keycloak refuses agents without a linked user.
4. Set `assertion.audience` to the realm's issuer, for example `https://kc.example.com/realms/agents`.

## Ory Hydra

A working setup is in [examples/hydra](https://github.com/cB-Sigma/wag-gateway/tree/main/examples/hydra).

1. Create a client with grant type `urn:ietf:params:oauth:grant-type:jwt-bearer` and the auth method you chose
   (`private_key_jwt` with the gateway's JWKS avoids a shared secret).
2. Add a trust relationship for the gateway's issuer and current public key
   (`POST /admin/trust/grants/jwt-bearer/issuers` with `allow_any_subject: true` and the allowed scopes). Repeat
   when you rotate the gateway's key.

Set the upstream client's token lifespan to at most the policy's `token_ttl`; longer tokens are refused unless you set
`accept_downstream_lifetime: true` (then they are passed through up to `max_downstream_token_ttl`, default 2h, and
logged). Non-Bearer token types are refused. No `jwt`-backend policy may list the upstream's assertion audience or
token endpoint as a resource.
