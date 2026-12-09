# Vault / OpenBao

The `vault` backend (alias `openbao`) returns a Vault token scoped for the agent. The gateway authenticates to Vault
itself; the grant never reaches Vault.

## Per-agent JWT login (recommended)

The gateway signs a 60-second login JWT under its own issuer for each request and logs in to Vault's JWT auth method.
Vault's role decides policies and lifetime.

```yaml
# fragment: add to a complete configuration
backends:
  - name: vault
    type: vault
    config:
      address: https://vault.example.com:8200
      namespace: ""                 # Vault Enterprise / HCP namespace
      ca_file: /etc/ssl/vault-ca.pem
      mode: token
      auth:
        method: jwt
        mount: jwt
        role: wag-agents            # default role; a policy may set params.vault_role
        audience: vault
```

Login JWT claims: `iss` (gateway), `sub` = `<registration>:<agent sub>`, `aud` = `audience`, and `wag_iss`,
`wag_sub`, `wag_tenant`, `wag_workspace`, `wag_agent_id`, `wag_aud_tenant`, `wag_registration`, `wag_policy`,
`wag_resource`, `scope`.

Vault side:

```sh
vault auth enable jwt
vault write auth/jwt/config oidc_discovery_url=https://wag.example.com bound_issuer=https://wag.example.com
vault write auth/jwt/role/wag-agents role_type=jwt user_claim=sub bound_audiences=vault \
  bound_claims='{"wag_workspace":"wrkspc_01...","wag_gateway":false}' token_policies=tickets-read \
  token_ttl=5m token_explicit_max_ttl=5m
```

After every login the gateway looks the token up and **revokes and refuses** it unless it expires within the policy's
`token_ttl` (plus five seconds), is not periodic, and is either not renewable or has an explicit max TTL within the
policy. Set the role's `token_ttl` and `token_explicit_max_ttl` to at most the policy's `token_ttl` (or use
`token_type=batch`).

Login JWTs for agents carry `wag_gateway: false` and audience `audience`; the gateway's own login (ssh mode) uses
`gateway_audience` (default `vault-gateway`). Audiences are plain names without `:`, so no policy resource (always an
absolute URI) can equal them and the gateway's access tokens can never log in to Vault. Bind agent roles with
`bound_claims` including `"wag_gateway": false`, and the gateway's own role with `"wag_gateway": true`.

The gateway calls `auth/token/lookup-self` with every issued token, which uses one of its `num_uses`; do not set
`token_num_uses=1`, and keep the default policy (or grant `lookup-self`) on the roles.

## AppRole or Kubernetes, with child tokens

The gateway logs in as itself and creates a child token per request through a token role.

```yaml
      # fragment: replaces auth in the vault backend's config
      auth:
        method: approle             # or kubernetes (role:, token_file:)
        role_id_file: /run/secrets/vault-role-id
        secret_id_file: /run/secrets/vault-secret-id
      token:
        role: wag-agents            # auth/token/create/wag-agents; its allowed_policies bound what can be handed out
        policies: [tickets-read]    # default; a policy may set params.vault_policies: "a,b"
```

Created tokens are non-renewable with `ttl` = `explicit_max_ttl` = the policy's `token_ttl`, and carry metadata
`wag_iss`, `wag_sub`, `wag_tenant`, `wag_workspace`, `wag_agent_id`, `wag_registration`, `wag_policy`,
`wag_resource` for Vault's audit log.

## Policy parameters

| Param | Meaning |
| --- | --- |
| `vault_role` | JWT auth role for this rule (jwt method) |
| `vault_policies` | comma-separated Vault policies for child tokens (approle/kubernetes) |

## For people (ID-JAG)

Token mode also serves policies for people ([People (ID-JAG)](../guides/id-jag.md)). A policy for people must name
its own `params.vault_role` (JWT login) or `params.vault_policies` (child tokens). It never falls back to the agents'
default role or policies, and the configuration check refuses one that would.

- **Per-person JWT login.** The login JWT's `sub` is the local user name, which never contains `:`, so it can never be
  an agent's `<registration>:<sub>`. It carries `subject_type: person`, `client_id` and `act.sub` (the client acting
  for the person), `idjag_identity_provider`, `idjag_iss`, `idjag_sub`, `idjag_user`, `idjag_policy` and
  `idjag_resource`, but no `wag_gateway` claim, so a role bound on `wag_gateway: false` for agents never accepts a
person. Agents' login JWTs carry `subject_type: agent`. The user name `gateway` is reserved; it is the subject of the
gateway's own login. Bind a role to one kind with
  `bound_claims: {subject_type: person}`, and set `user_claim: sub` so each person gets their own entity alias.
- **Child tokens** get `display_name: idjag-<user>` and the same facts in their metadata (`idjag_user`,
  `idjag_client`, ...).

