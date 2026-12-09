# Vault

An agent exchanges a grant for a **real Vault token** that names the agent and carries only the policy its workspace
allows.

```
agent ──grant──▶ wag-gateway ──per-agent JWT──▶ Vault JWT auth (role wag-agents) ──▶ Vault token ──▶ agent
```

The gateway checks the grant and the `db-readers` policy, signs a short JWT for this agent (`sub` = the agent,
`aud` = `vault`, plus `wag_*` claims) and logs into Vault's JWT auth method with it. Vault's role decides the
token's policies and lifetime from those claims (`bound_claims: {wag_workspace: wrkspc_demo}`). Vault still enforces
what the token can do, as the example's last step shows.

## Run

```sh
../common/setup.sh            # once
docker compose up -d
./run.sh
docker compose down -v
```

`run.sh` checks:
1. The grant gets an `hvs.` token.
2. `lookup-self` shows the agent's name, the `default` and `demo-read` policies, and a TTL of 5 minutes or less.
3. The token reads `secret/demo/db`.
4. Vault refuses a write with 403.
5. Presenting the same grant again is refused (`invalid_grant`, replay).

## Files

- [`gateway.yaml`](gateway.yaml): one `vault` backend, one policy.
- [`vault-setup.sh`](vault-setup.sh): the Vault side. It sets up JWT auth trusting `http://gateway:8080/jwks.json`, the `wag-agents` role and a KV secret.

## In production

- Use HTTPS, a stable signing key and a real issuer registration.
- Give Vault's JWT auth `jwks_url` the gateway's public URL.
- Bind roles on `wag_workspace`, `wag_registration` or `sub`, not on the audience alone.

See [docs/backends/vault.md](../../docs/backends/vault.md) for the backend's options (AppRole and Kubernetes auth,
namespaces, token TTL checks).
