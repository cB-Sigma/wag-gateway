# SSH certificates

An agent generates an SSH key and has the gateway get it **signed by Vault's SSH CA**. It then logs into an OpenSSH
server that trusts that CA and has never seen the agent's key. This is the flow [ShellSetu](https://github.com/cB-Sigma/shellsetu) uses.

```
agent ──grant──▶ wag-gateway ──▶ access token (aud = https://ssh.example.test/sign)
agent ──token + public key──▶ wag-gateway /ssh/sign ──▶ Vault ssh/sign/agents ──▶ certificate ──▶ agent
agent ──certificate──▶ sshd (TrustedUserCAKeys = Vault's CA) ──▶ shell as deploy
```

The gateway logs into Vault as itself (role `wag-gateway`, `sub` = `gateway`). It asks for a certificate whose key ID is
the agent's identity and whose principals and lifetime the `shell` policy allows. It then checks Vault's answer: a user
certificate for the submitted key, exactly those principals, and bounded validity.

## Run

```sh
../common/setup.sh            # once
docker compose up -d
./run.sh
docker compose down -v
```

`run.sh` checks:
1. A token for the signing endpoint.
2. A certificate for `deploy` whose key ID names the agent; `ssh-keygen -L` shows it.
3. An SSH login as `deploy`.
4. A token the same agent got for a *different* resource is refused at `/ssh/sign` (403). A resource server that
   receives an agent's token can't mint certificates with it.

## Files

- [`gateway.yaml`](gateway.yaml): a `vault` backend in `ssh` mode and the `shell` policy (`ssh_resource`,
  `ssh_principals`, `ssh_ttl`).
- [`vault-setup.sh`](vault-setup.sh): the SSH CA, the `agents` role (`allow_user_key_ids` keeps the agent's key
  ID) and the gateway's JWT role.
- [`sshd/`](sshd/): fetches Vault's CA public key and sets `TrustedUserCAKeys`.

See [docs/backends/ssh.md](../../docs/backends/ssh.md) for the `/ssh/sign` API.
