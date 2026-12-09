# Vault / OpenBao tokens

Agents, and clients acting for people, exchange their grant for a **short-lived Vault (or OpenBao) token** with only
the policies you choose. The gateway signs a 60-second login JWT per request and logs in to Vault's JWT auth method,
so Vault sees each agent and each person as their own entity alias. No Vault credential is stored in the gateway.
Reference: [Vault / OpenBao backend](../backends/vault.md).

## Configuration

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
  - name: vault
    type: vault                       # or openbao: the same API
    config:
      address: https://vault.example.com:8200
      ca_file: /etc/ssl/vault-ca.pem  # if Vault's certificate isn't publicly trusted
      mode: token
      auth:
        method: jwt
        role: wag-agents              # the agents' default role
        audience: vault               # the roles' bound_audiences

policies:
  - name: db-readers
    issuer: acme
    match: {workspace: [wrkspc_01JwQvzr7rXLA5AGx3HKfFUJ]}
    resources: [https://vault.example.com:8200]   # the identifier agents ask for
    backend: vault
    token_ttl: 5m

  # People (ID-JAG): a policy for people names its own role; it never falls back to wag-agents.
  - name: people-db-readers
    identity_provider: corp
    match: {users: [alice], clients: [desk-agent]}
    resources: [https://vault.example.com:8200]
    backend: vault
    token_ttl: 5m
    params:
      vault_role: wag-people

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

Leave out `identity_providers`, `clients`, `users` and the people policy if only agents need tokens. With AppRole or
Kubernetes auth instead of JWT login, the gateway creates child tokens through a token role
([details](../backends/vault.md#approle-or-kubernetes-with-child-tokens)); a policy for people then sets
`params.vault_policies`.

## Set up Vault

```sh
vault auth enable jwt
vault write auth/jwt/config oidc_discovery_url=https://wag.example.com bound_issuer=https://wag.example.com
# (or jwks_url=https://wag.example.com/jwks.json if Vault can't use discovery)

vault policy write db-read - <<'EOF'
path "secret/data/db/*" { capabilities = ["read"] }
EOF

# Agents of one workspace. wag_gateway=false keeps the gateway's own login out.
vault write auth/jwt/role/wag-agents - <<'EOF'
{"role_type": "jwt", "user_claim": "sub", "bound_audiences": ["vault"],
 "bound_claims": {"subject_type": "agent", "wag_workspace": "wrkspc_01JwQvzr7rXLA5AGx3HKfFUJ", "wag_gateway": false},
 "token_policies": ["db-read"], "token_ttl": "5m", "token_explicit_max_ttl": "5m"}
EOF

# People: their login JWT says subject_type=person; sub is the local user name.
vault write auth/jwt/role/wag-people - <<'EOF'
{"role_type": "jwt", "user_claim": "sub", "bound_audiences": ["vault"],
 "bound_claims": {"subject_type": "person", "idjag_identity_provider": "corp", "client_id": "desk-agent"},
 "token_policies": ["db-read"], "token_ttl": "5m", "token_explicit_max_ttl": "5m"}
EOF
```

- **Lifetimes.** After each login the gateway looks the token up, and **revokes and refuses** it unless it expires
  within the policy's `token_ttl` (plus 5 s) and is not renewable beyond it. Keep the roles' `token_ttl` and
  `token_explicit_max_ttl` at most the policy's `token_ttl` (or use `token_type=batch`).
- **Don't set `token_num_uses=1`**: the gateway's `lookup-self` uses one. Keep the `default` policy (or grant
  `lookup-self`).
- Vault must reach the gateway's discovery document or JWKS over `https`.

## Test it

With a [stand-in issuer](index.md#stand-in-issuer) registered as `acme` on a staging gateway:

```sh
wag mint -seed staging -aud https://wag.example.com -claim workspace=wrkspc_01JwQvzr7rXLA5AGx3HKfFUJ |
  wag redeem -json -resource https://vault.example.com:8200 https://wag.example.com/token > out.json
jq -r .body.access_token out.json > vault-token        # starts with hvs.
VAULT_TOKEN=$(cat vault-token) vault token lookup      # policies [db-read default], ttl at most 5m
```

For a person, with the stand-in identity provider of [ID-JAG with Okta](idjag-okta.md#test-it):

```sh
wag mint-idjag -seed staging-idp -iss https://acme.okta.com -sub 00u1a2b3c4d5e6f7 -client-id desk-agent \
    -aud https://wag.example.com -resource https://vault.example.com:8200 |
  wag redeem -client-id desk-agent -client-secret-file /run/secrets/desk-agent https://wag.example.com/token
```

**Success:** `HTTP 200`, an `hvs.` token (`expires_in` at most 300) that reads `secret/data/db/*` and is refused
anything else by Vault.

**Failure:**

| Answer | Cause |
| --- | --- |
| `invalid_grant`: "the downstream identity system refused this agent" (people: "...refused the token request") | Vault answered 400 or 403 to the login: the role's `bound_claims` or `bound_audiences` don't match, or Vault couldn't verify the login JWT (discovery or JWKS unreachable from Vault, `bound_issuer` mismatch). Vault's message is in the gateway's log. |
| `server_error`: "token issuance failed" | Vault's token outlives the policy (the log says to set the role's `token_ttl` and `token_explicit_max_ttl`), or another unexpected Vault answer |
| `temporarily_unavailable` (503) | Vault is unreachable |

The [vault](https://github.com/cB-Sigma/wag-gateway/tree/main/examples/vault) and
[openbao](https://github.com/cB-Sigma/wag-gateway/tree/main/examples/openbao) examples run the agents' half of this
against real Vault 1.21 and OpenBao 2.5 in CI. The people half (per-person login JWT, `subject_type: person`) is
covered by the backend's unit tests against a fake Vault server, not by an example.
