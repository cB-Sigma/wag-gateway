# Ory Hydra

An agent, or a client acting for a person (ID-JAG), gets an **Ory Hydra access token whose subject is that agent or
person**. The gateway uses Hydra's jwt-bearer grant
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
4. People (ID-JAG): the client `desk-agent`, acting for `alice` with an ID-JAG from the mock identity provider, gets a
   Hydra token with `sub` = `person@corp:alice`, and introspection reports it active.
5. `bob` is linked at the gateway but Hydra has no trust relationship for his subject: Hydra refuses him.

## The Hydra side ([`hydra-setup.sh`](hydra-setup.sh))

Two admin API calls:

- **Client** `wag-gateway`: grant type `urn:ietf:params:oauth:grant-type:jwt-bearer` and `client_secret_basic`
  (`private_key_jwt` avoids the shared secret).
- **Trust relationships** (`POST /admin/trust/grants/jwt-bearer/issuers`), one per subject: issuer = the gateway's
  issuer, `jwk` = its current public key, `subject` = the demo agent's `demo:<agent>` or the person's
  `person@corp:alice`, scope `tickets:read`. Not `allow_any_subject`: Hydra would then accept any subject the
  gateway's key signs, so Hydra could no longer refuse `bob`.

The gateway's `tickets-people` policy sets `params.upstream_scope` (required for people). The client `desk-agent`
authenticates with `client_secret_basic` (a random secret that `../common/setup.sh` writes to `../common/desk-agent-secret`; not committed). The identity
provider is a mock: `wag mint-idjag` signs its ID-JAGs, with keys from `../common/setup.sh`.

Hydra trusts a static key, not a JWKS URL. Rerun the setup whenever the gateway's key changes. This example's gateway
generates a new key at every start; production should use a stable `signing.key_file` and add the next key before rotating.

Other details:

- The assertion's audience is Hydra's token endpoint under its public issuer (`assertion.audience`).
- `TTL_ACCESS_TOKEN` is 5 minutes, matching the policy's `token_ttl`. The gateway refuses upstream tokens that would
  outlive the policy, unless you set `accept_downstream_lifetime`.
