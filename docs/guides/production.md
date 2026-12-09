# Running in production

What the gateway needs around it: TLS, a shared replay store when you run more than one instance, a key-rotation
routine, log collection and an upgrade path. Everything here is configuration the gateway has today; there is no
admin API and no metrics endpoint.

## A production configuration

```yaml
issuer: https://wag.example.com            # the public URL clients and downstream systems use
listen: ":8080"                            # behind a TLS-terminating proxy or load balancer
log_level: info

signing:
  key_file: /run/secrets/wag-signing-key.pem
  published_key_files: []                  # older keys during a rotation (see below)

replay:
  type: redis
  redis:
    addr: redis.internal:6379
    username: wag-gateway
    password_file: /run/secrets/redis-password
    tls: true
    db: 0

rate_limit:
  per_second: 20                           # per issuer registration (and per identity provider)
  burst: 40

issuers:
  - name: acme
    issuer: https://identity.anthropic.com/issuers/iss_abcdefghijklmnopqrstuv
    keys:
      discovery: true
      max_stale: 1h                        # keep working this long if the issuer is unreachable

policies:
  - name: acme-triage
    issuer: acme
    match: {workspace: [wrkspc_01JwQvzr7rXLA5AGx3HKfFUJ]}
    resources: [https://mcp.example.com/mcp]
    scopes: {allowed: [tickets:read], default: [tickets:read]}
    token_ttl: 5m
```

Never set `insecure_dev` in production: it allows `http` URLs, generated keys and non-AWS/Google endpoints.

## TLS

The `issuer` must be an `https` URL. Either terminate TLS in front of the gateway (a reverse proxy, ingress or load
balancer forwarding to `listen`), or serve it directly:

```yaml
# fragment: serve HTTPS directly
tls:
  cert_file: /etc/wag-gateway/tls/fullchain.pem
  key_file: /etc/wag-gateway/tls/privkey.pem
```

The certificate is read at startup; renewing it needs a restart. Downstream systems that trust the gateway (AWS, Google,
Entra, Vault, Kubernetes, Keycloak) fetch `https://<issuer>/.well-known/openid-configuration` and `/jwks.json`, so
those two paths must be reachable from them with a publicly trusted certificate (or one they are configured to trust).
AWS also requires no port in the issuer URL. Behind a proxy, the log's `remote` is the proxy's address.

The HTTP server limits headers to 32 KiB and the token request body to 64 KiB, with read and write timeouts
(5 s for headers, 15 s to read, 30 s to write). Each backend call is bounded to 20 s.

Outbound calls (issuer keys, backends, policy decision points) honour `HTTPS_PROXY` and `NO_PROXY`; Client ID
Metadata Document fetches go direct.

## Several instances (HA)

Run two or more gateways behind a load balancer when you need availability. They must share:

- **The replay store.** `replay.type: redis`, one Redis for all instances. With `memory`, each instance would accept
  the same grant once. Run Redis with `maxmemory-policy noeviction`: under memory pressure it then refuses new entries
  (the gateway answers 503) instead of evicting `jti`s, which would let a grant be used twice.
- **The signing keys.** The same `key_file` and `published_key_files` everywhere, so every instance's tokens verify
  against the same `/jwks.json`.
- **The configuration.** The same file: a policy that differs between instances makes answers depend on the load
  balancer.
- **Clocks.** NTP-synced; `clock_skew` (default 10 s) is the tolerance.

`GET /readyz` pings Redis (2 s timeout) and answers 503 when it can't, so a load balancer can take an instance out.
`GET /healthz` answers `ok` whenever the process serves.

A single instance with `replay.type: memory` is fine for small set-ups, but its replay cache is lost on restart: a
grant presented just before a restart could be presented again after it, within its remaining lifetime (at most
`max_assertion_lifetime`, 60 s by default). On `SIGTERM` or `SIGINT` the gateway stops accepting connections and
finishes requests in flight for up to 10 s.

## Key rotation

The gateway publishes every key in `/jwks.json` (with `Cache-Control: max-age=300`) and signs with `key_file`. To
rotate without breaking tokens in flight or downstream caches:

1. Generate the new key: `wag-gateway keygen > new.pem` (ES256; keep ES256 if AWS, Google Cloud or Kubernetes trust
   the gateway).
2. **Pre-publish:** add `new.pem` to `published_key_files`, restart every instance, and wait until downstream systems
   have refetched the key set (at least 5 minutes; longer for systems that cache keys longer).
3. **Switch:** make `new.pem` the `key_file` and move the old key to `published_key_files`; restart every instance.
4. **Retire:** once every token the old key signed has expired (the longest `token_ttl`, and `max_downstream_token_ttl`
   for Entra and upstream tokens), remove it from `published_key_files` and restart.

Systems that copied the key rather than fetching it need updating by hand: Ory Hydra's trust relationships
(`POST /admin/trust/grants/jwt-bearer/issuers` with the new key), and a Google workload identity provider whose JWKS
you uploaded (`--jwk-json-path`).

Issuer keys (the agent platforms' and identity providers') rotate on their own: the gateway refreshes them every
`refresh_interval` (15 m) and refetches on an unknown `kid`, at most every `min_refetch_interval` (30 s).

## Logs and audit

Logs are JSON lines on stderr (`log_level` sets the threshold). Collect them; they are the audit record of what was
issued. One line per token request:

```json
{"level":"INFO","msg":"token issued","registration":"acme","agent":"...","jti_sha256":"4f1c...","policy":"acme-triage",
 "resource":"https://mcp.example.com/mcp","backend":"default","scope":"tickets:read","expires_in":300,"duration":1203554}
{"level":"INFO","msg":"token refused","error":"invalid_grant","reason":"agent_not_allowed","actor":"administrator",
 "description":"no policy allows this agent","cause":"","duration":412870}
```

- For people, `token issued` adds `profile: idjag`, `identity_provider`, `client`, `user` and an `audit` field such as
  `person alice via client desk-agent`, and `principal` for backends that act as a downstream identity (a Google
  service account).
- With an external policy, the line has `external_policy`, `external_decision` and `external_request_id`.
- `/ssh/sign` logs `ssh certificate issued` with the principals, `key_id` and `serial`, or `ssh sign refused` /
  `ssh sign failed`.
- Refusals with HTTP 5xx are logged at `ERROR`. Grants, tokens, secrets and credentials are never logged; the `jti`
  appears only as a hash (`jti_sha256`).
- Startup warnings worth alerting on: `insecure_dev is enabled`, `policy allows every agent of its issuer
  registration`, `could not fetch issuer keys at startup`, `no issuers configured`.

`duration` is in nanoseconds. The `reason` field is a stable code; [Troubleshooting](../reference/troubleshooting.md) lists every one.

**Metrics:** the gateway has no metrics endpoint. Derive rates and error ratios from the log lines (`msg`, `error`,
`reason`, `duration`), and watch `/readyz`.

## Limits and abuse

- `rate_limit` bounds token requests per issuer registration and per identity provider (over it: 503 with
  `Retry-After: 1`).
- Refusals tell an unauthenticated caller whether an issuer or tenant is registered (the draft wants the right party
  to be able to act). Rate-limit if that matters.
- Client ID Metadata Document fetches have their own per-host limit (`cimd.rate_limit`).

## Upgrades

1. Read the release notes for configuration changes. The configuration is strict, so a renamed or removed field
   fails at startup rather than being ignored.
2. Run the new binary's check against your real file before switching:
   `wag-gateway check -config /etc/wag-gateway/config.yaml` (the container: `docker run --rm -v ...
   ghcr.io/cb-sigma/wag-gateway:<version> check -config /etc/wag-gateway/config.yaml`).
3. Roll instances one at a time; with Redis, old and new instances share the replay store. `wag-gateway version`
   prints the version.

The container image is distroless and runs as non-root (`nonroot`), with build provenance attested in the release
workflow.
