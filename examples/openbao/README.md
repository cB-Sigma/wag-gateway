# OpenBao

An agent exchanges a grant for a **real OpenBao token** that names the agent and carries only the policy its workspace
allows.

```
agent ──grant──▶ wag-gateway ──per-agent JWT──▶ OpenBao JWT auth (role wag-agents) ──▶ OpenBao token ──▶ agent
```

The gateway checks the grant and the `db-readers` policy, signs a short JWT for this agent (`sub` = the agent,
`aud` = `vault`, plus `wag_*` claims) and logs into OpenBao's JWT auth method with it. OpenBao's role decides the
token's policies and lifetime from those claims (`bound_claims: {wag_workspace: wrkspc_demo}`). OpenBao still enforces
what the token can do, as the example's last step shows.

## Run

```sh
../common/setup.sh            # once
docker compose up -d
./run.sh
docker compose down -v
```

`run.sh` checks:
1. The grant gets an `s.` token.
2. `lookup-self` shows the agent's name, the `default` and `demo-read` policies, and a TTL of 5 minutes or less.
3. The token reads `secret/demo/db`.
4. OpenBao refuses a write with 403.
5. Presenting the same grant again is refused (`invalid_grant`, replay).

## Files

- [`gateway.yaml`](gateway.yaml): one backend of type `vault` (OpenBao keeps Vault's API), one policy.
- [`openbao-setup.sh`](openbao-setup.sh): the OpenBao side (the `bao` CLI). It sets up JWT auth trusting `http://gateway:8080/jwks.json`, the `wag-agents` role and a KV secret.

## In production

- Use HTTPS, a stable signing key and a real issuer registration.
- Give OpenBao's JWT auth `jwks_url` the gateway's public URL.
- Bind roles on `wag_workspace`, `wag_registration` or `sub`, not on the audience alone.

See [docs/backends/vault.md](../../docs/backends/vault.md) for the backend's options (AppRole and Kubernetes auth,
namespaces, token TTL checks).
