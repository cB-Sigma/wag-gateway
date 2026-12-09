# SSH certificates

A `vault` backend in `ssh` mode signs short-lived SSH user certificates with Vault's (or OpenBao's) SSH secrets
engine. This is how [ShellSetu](https://github.com/cB-Sigma/shellsetu) gives AI agents a shell: the agent gets a
gateway access token for ShellSetu, and ShellSetu exchanges it for a certificate for a key it generates.

```yaml
# fragment: add to a complete configuration
backends:
  - name: default
    type: jwt
  - name: vault-ssh
    type: vault
    config:
      address: https://vault.example.com:8200
      mode: ssh
      auth:
        method: jwt                 # the gateway logs in as itself (sub "gateway"); approle/kubernetes also work
        role: wag-gateway
      ssh:
        mount: ssh
        role: agents
        max_ttl: 10m

policies:
  - name: shell-deployers
    issuer: acme
    match: {workspace: [wrkspc_ops]}
    resources: [https://shell.example.com/ssh]
    backend: default                # the access token for ShellSetu is the gateway's own JWT
    params:
      ssh_backend: vault-ssh
      ssh_resource: https://shell.example.com/ssh   # dedicated audience; must be one of resources
      ssh_principals: deploy,readonly
      ssh_ttl: 5m
```

## API

```http
POST /ssh/sign
Authorization: Bearer <access token issued by this gateway>
Content-Type: application/json

{"public_key": "ssh-ed25519 AAAAC3Nz...", "principals": ["deploy"]}
```

```json
{
  "certificate": "ssh-ed25519-cert-v01@openssh.com AAAA...",
  "principals": ["deploy"],
  "valid_before": "2026-12-09T10:05:00Z",
  "key_id": "wag:acme:wimse://identity.anthropic.com/issuers/iss_abc/agent/agent_1",
  "serial": "4f3a..."
}
```

- `principals` is optional and must be a subset of the policy's `ssh_principals` (default: all of them).
- The token's audience must be the policy's `ssh_resource`. A token issued for any other resource (say, an MCP
  server the same agent uses) is refused, so a resource server that receives an agent's token cannot mint
  certificates with it.
- The gateway re-checks the policy recorded in the token: it must still exist, belong to the same registration, still
  match the agent, and name an `ssh_backend`. Removing an agent from the policy stops new certificates at once.
- A certificate never outlives the access token, the policy's `ssh_ttl` or the backend's `max_ttl`. The CA's answer is
  checked (user certificate, the submitted key, exactly the requested principals, bounded validity) and the response
  reports the certificate's real `valid_before` and `key_id`.
- Accepted keys: Ed25519, ECDSA, RSA of at least 2048 bits, and their security-key variants; not certificates.
- Errors: `401 invalid_token` (bad or missing token), `403 access_denied` (policy), `400 invalid_request` (body or
  key), `502 server_error` (the CA failed).

Vault side: the SSH role must allow the principals, `allow_user_certificates=true`, `allow_user_key_ids=true` (so the
`key_id` above is kept) and a `max_ttl` at least the gateway's `max_ttl`.

## For people (ID-JAG)

A policy for people (`identity_provider`, see [People (ID-JAG)](../guides/id-jag.md)) can issue SSH certificates too,
with the same `ssh_backend`, `ssh_resource` and `ssh_ttl` parameters. Two things differ:

- **The principals are the person's own**: `users[].ssh_principals`, by default the user name. A policy for people
  can't set `params.ssh_principals`. A person gets someone else's login only if you list it in their
  `ssh_principals`.
- **The key id records the client acting for the person**: `idjag:<identity provider>:<user>:client:<client_id>`.
  The SSH server's logs show who it was and through which client.

```yaml
# fragment: add to a complete configuration
users:
  - name: alice
    links: [{identity_provider: corp, subject: 00u1a2b3c4d5e6f7}]
    ssh_principals: [alice]
policies:
  - name: people-shell
    identity_provider: corp
    match: {users: [alice], clients: [desk-agent]}
    resources: [https://ssh.example.com]
    backend: default
    params: {ssh_backend: vault-ssh, ssh_resource: https://ssh.example.com, ssh_ttl: 5m}
```

At every request the gateway checks again that:

- the policy still exists and is a policy for people;
- the user is still in `users` and still linked exactly as when the token was issued: by the same subject, or by
  the same email address. The token records an id of that email link rather than the address. The id is a pseudonym
  (an unkeyed hash), not a secret: someone who holds the token and guesses the address can confirm it.
- the identity provider still has the same issuer and tenant, and still accepts the client;
- the client is still in `clients`;
- the policy still allows that user and client.
