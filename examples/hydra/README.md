# Ory Hydra

An agent gets an **Ory Hydra access token whose subject is the agent**. The gateway uses Hydra's jwt-bearer grant
(RFC 7523) with a trust relationship for the gateway's issuer.

```
agent ──grant──▶ wag-gateway ──re-signed assertion (iss = gateway, sub = demo:<agent>)──▶ Hydra /oauth2/token ──▶ token ──▶ agent
```

## Run

```sh
../common/setup.sh            # once
docker compose up -d
./run.sh                      # runs ./hydra-setup.sh first if Hydra has no client yet
docker compose down -v
```

`run.sh` checks:
1. A token with scope `tickets:read`, issued by `http://localhost:4444` with `sub` set to `demo:<agent>`.
2. Hydra's introspection reports it active.
3. A replayed grant is refused.

## The Hydra side ([`hydra-setup.sh`](hydra-setup.sh))

Two admin API calls:

- **Client** `wag-gateway`: grant type `urn:ietf:params:oauth:grant-type:jwt-bearer` and `client_secret_basic`
  (`private_key_jwt` avoids the shared secret).
- **Trust relationship** (`POST /admin/trust/grants/jwt-bearer/issuers`): issuer = the gateway's issuer, `jwk` = its
  current public key, `allow_any_subject: true` (one subject per agent), scope `tickets:read`.

Hydra trusts a static key, not a JWKS URL. Rerun the setup whenever the gateway's key changes. This example's gateway
generates a new key at every start; production should use a stable `signing.key_file` and add the next key before rotating.

Other details:

- The assertion's audience is Hydra's token endpoint under its public issuer (`assertion.audience`).
- `TTL_ACCESS_TOKEN` is 5 minutes, matching the policy's `token_ttl`. The gateway refuses upstream tokens that would
  outlive the policy, unless you set `accept_downstream_lifetime`.
