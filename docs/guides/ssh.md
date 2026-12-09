# SSH certificates

Agents, and clients acting for people, get **short-lived SSH user certificates** from Vault's (or OpenBao's) SSH CA.
Two steps: the grant buys a gateway access token for a dedicated SSH resource, then that token buys a certificate for
a public key at `POST /ssh/sign`. The gateway logs in to Vault as itself; agents never talk to Vault. Reference:
[SSH certificates](../backends/ssh.md).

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
    type: jwt                         # issues the access token for /ssh/sign
  - name: vault-ssh
    type: vault
    config:
      address: https://vault.example.com:8200
      mode: ssh
      auth:
        method: jwt                   # the gateway logs in as itself: sub "gateway", aud vault-gateway
        role: wag-gateway
      ssh:
        mount: ssh
        role: agents
        max_ttl: 10m

policies:
  - name: shell-deployers
    issuer: acme
    match: {workspace: [wrkspc_ops]}
    resources: [https://ssh.example.com/sign]       # dedicated to SSH
    backend: default
    params:
      ssh_backend: vault-ssh
      ssh_resource: https://ssh.example.com/sign
      ssh_principals: deploy,readonly
      ssh_ttl: 5m

  # People: their principals come from users[].ssh_principals, never from params.
  - name: people-shell
    identity_provider: corp
    match: {users: [alice], clients: [desk-agent]}
    resources: [https://ssh.example.com/people]
    backend: default
    params:
      ssh_backend: vault-ssh
      ssh_resource: https://ssh.example.com/people
      ssh_ttl: 5m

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
    ssh_principals: [alice]           # default: the user name
```

A certificate never outlives the access token, the policy's `ssh_ttl` or the backend's `max_ttl`.

## Set up Vault and the SSH servers

```sh
vault auth enable jwt
vault write auth/jwt/config oidc_discovery_url=https://wag.example.com bound_issuer=https://wag.example.com

vault policy write ssh-sign - <<'EOF'
path "ssh/sign/agents" { capabilities = ["update"] }
EOF
# Only the gateway's own login: sub "gateway", audience vault-gateway, wag_gateway=true.
vault write auth/jwt/role/wag-gateway - <<'EOF'
{"role_type": "jwt", "user_claim": "sub", "bound_subject": "gateway", "bound_audiences": ["vault-gateway"],
 "bound_claims": {"wag_gateway": true}, "token_policies": ["ssh-sign"], "token_ttl": "10m"}
EOF

vault secrets enable ssh
vault write ssh/config/ca generate_signing_key=true
# allow_user_key_ids keeps the gateway's key id (who the certificate is for).
vault write ssh/roles/agents - <<'EOF'
{"key_type": "ca", "allow_user_certificates": true, "allowed_users": "deploy,readonly,alice",
 "allow_user_key_ids": true, "ttl": "5m", "max_ttl": "10m", "default_extensions": {"permit-pty": ""}}
EOF
```

On each SSH server, trust the CA:

```sh
curl -s https://vault.example.com:8200/v1/ssh/public_key > /etc/ssh/vault-ca.pub
echo 'TrustedUserCAKeys /etc/ssh/vault-ca.pub' > /etc/ssh/sshd_config.d/vault-ca.conf
systemctl reload sshd
```

The SSH role's `max_ttl` must be at least the backend's `max_ttl`, and its `allowed_users` must include every
principal a policy or user lists.

## Test it

With a [stand-in issuer](index.md#stand-in-issuer) registered as `acme` on a staging gateway:

```sh
ssh-keygen -q -t ed25519 -N '' -f agent_key
wag mint -seed staging -aud https://wag.example.com -claim workspace=wrkspc_ops |
  wag redeem -json -resource https://ssh.example.com/sign https://wag.example.com/token |
  jq -r .body.access_token > token.txt
jq -n --arg k "$(cat agent_key.pub)" '{public_key: $k, principals: ["deploy"]}' |
  curl -s -H "Authorization: Bearer $(cat token.txt)" -H 'Content-Type: application/json' -d @- \
    https://wag.example.com/ssh/sign > cert.json
jq -r .certificate cert.json > agent_key-cert.pub
ssh-keygen -L -f agent_key-cert.pub          # Key ID: "wag:acme:<agent sub>", Principals: deploy
ssh -i agent_key deploy@server.example.com
```

For a person, redeem an ID-JAG for `https://ssh.example.com/people` as in [ID-JAG with Okta](idjag-okta.md#test-it)
(`-resource https://ssh.example.com/people`); the certificate's principals are `alice` and its key id
`idjag:corp:alice:client:desk-agent`.

**Success:** `/ssh/sign` answers `200` with `certificate`, `principals`, `valid_before`, `key_id` and `serial`, and
the SSH login works.

**Failure** at `/ssh/sign`:

| Answer | Cause |
| --- | --- |
| `401 invalid_token` | missing or invalid token, or one about to expire |
| `403 access_denied`, "the access token was not issued for this policy's SSH resource" | a token for another resource (say, an MCP server the same agent uses) |
| `403 access_denied`, "a requested principal is not allowed" | `principals` outside the policy's `ssh_principals` (or the user's) |
| `403 access_denied`, "the agent no longer matches its policy" / "the person no longer matches the policy" | the policy changed since the token was issued |
| `400 invalid_request` | body isn't JSON with `public_key`, or the key type isn't accepted (RSA under 2048 bits, certificates) |
| `502 server_error` | Vault couldn't sign, or its certificate didn't match the request (log: `ssh sign failed`) |

The [ssh-certs example](https://github.com/cB-Sigma/wag-gateway/tree/main/examples/ssh-certs) runs the agents' half
against real Vault and OpenSSH in CI, including the refusal of a token for another resource. The people half is
covered by the gateway's unit tests, not by an example.
