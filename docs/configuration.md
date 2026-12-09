# Configuration

One YAML file, passed with `-config` (or `WAG_CONFIG`). Unknown fields are errors.

- `${VAR}` is replaced from the environment before parsing (not inside comment lines). An unset, empty or multi-line
  variable is an error, so a missing value can never silently widen a rule.
- Secrets are read from files (`*_file` fields), never written inline.
- `WAG_LISTEN`, `WAG_ISSUER` and `WAG_LOG_LEVEL` override the matching fields.

Validate a file without serving: `wag-gateway check -config config.yaml`.

## Top level

| Field | Default | Meaning |
| --- | --- | --- |
| `issuer` | required | This gateway's issuer identifier (https URL). Grants must name it in `aud`. A path is allowed (`https://host/oauth2`); every endpoint then lives under it. |
| `listen` | `:8080` | Listen address. |
| `token_path` | `/token` | Token endpoint path, relative to the issuer's path. |
| `accept_token_endpoint_audience` | `false` | Also accept the token endpoint URL as `aud` (Claude Tag when its Issuer URL field is left empty). |
| `clock_skew` | `10s` | Tolerance on `exp`, `nbf`, `iat`. At most `60s`. |
| `max_token_ttl` | `10m` | Upper bound for every policy's `token_ttl`. |
| `max_downstream_token_ttl` | `2h` | Upper bound for tokens whose lifetime a downstream system decides (Entra; upstreams with `accept_downstream_lifetime`). |
| `rate_limit.per_second`, `rate_limit.burst` | off | Token requests per second per issuer registration. |
| `log_level` | `info` | `debug`, `info`, `warn`, `error`. Logs are JSON on stderr. |
| `tls.cert_file`, `tls.key_file` | off | Serve HTTPS directly. Usually TLS terminates at a proxy. |
| `insecure_dev` | `false` | Allows `http://` agent issuers and key URLs and a generated signing key. Development only. Identity provider issuers and their key URLs must be `https://` even so, except on `localhost`, `127.0.0.1` or `[::1]` (mock identity providers), and the gateway's own `issuer` may be `http://` only on localhost or a loopback address when identity providers are configured. |

## `signing`

| Field | Meaning |
| --- | --- |
| `key_file` | Active PEM private key: P-256 (ES256) or Ed25519 (EdDSA). Generate with `wag-gateway keygen`. |
| `published_key_files` | Older keys still published in `/jwks.json` during rotation. |
| `generate`, `algorithm` | Generate an in-memory key (needs `insecure_dev`). |

Key ids are RFC 7638 thumbprints. To rotate: add the new key as `key_file`, move the old one to
`published_key_files`, and remove it once every token it signed has expired.

## `replay`

Each grant's `jti` may be used once. The cache is mandatory.

| Field | Meaning |
| --- | --- |
| `type` | `memory` (one instance only) or `redis`. |
| `memory_capacity` | Maximum live entries (default 1,000,000). A full cache refuses requests. |
| `redis.addr`, `redis.username`, `redis.password_file`, `redis.db`, `redis.tls`, `redis.prefix` | Redis connection. Several instances must share one Redis and keep their clocks NTP-synced. |

## `issuers`

One entry per Workload Identity Provider you trust. Never one per agent.

```yaml
issuers:
  - name: acme                      # letters, digits, . _ - ; not "wag"
    issuer: https://identity.anthropic.com/issuers/iss_abc
    profile: wag                    # or claude-tag
    keys:
      discovery: true               # or jwks_uri: https://..., or jwks_file: path, or jwks: {inline JWK Set}
      refresh_interval: 15m
      min_refetch_interval: 30s     # rate limit on refetches for an unknown kid
      max_stale: 1h                 # how long old keys work while the issuer is unreachable
    algorithms: [ES256]             # ES256, ES384, ES512, EdDSA, RS256, PS256; never none or HMAC
    max_assertion_lifetime: 60s     # bound on exp - iat (claude-tag: 11m)
    tenant: {claim: tenant, value: iss_abc}   # required when several registrations share an issuer
    aud_tenants: [acme-prod]        # accepted aud_tenant values; if empty, a grant with aud_tenant is refused
    default_resource: https://api.example.com # used when a request has no resource (Claude Tag)
```

Rules enforced at startup: issuers are https without query or fragment; registrations that share an issuer must all
pin a tenant, with the same claim name and distinct values, so a grant matches at most one registration.

## `backends`

A list of named backends. If you configure none, there is one called `default` of type `jwt`.

```yaml
backends:
  - name: default
    type: jwt
  - name: vault-ssh
    type: vault          # vault, openbao, entra, upstream, keycloak, hydra
    config: { ... }      # type-specific; see the Backends pages
```

## `policies`

Rules are checked in order. The first rule that matches the agent **and** lists the requested resource wins.

```yaml
policies:
  - name: triage
    issuer: acme                    # the registration name
    match:                          # all listed fields must match; within a field, any value
      workspace: [wrkspc_1]
      agent_id: [agent_011...]
      sub: [wimse://...]
      sub_prefix: [wimse://identity.anthropic.com/issuers/iss_abc/agent/]
      aud_tenant: [acme-prod]
      claims: {platform: [managed_agents], roles: [databases-team]}   # string or array-of-string claims
      # all_agents: true            # explicit opt-in to every agent of the registration
    resources: [https://mcp.example.com/mcp]
    scopes:
      allowed: [tickets:read, comments:write]
      default: [tickets:read]       # used when the request has no scope
      mode: strict                  # strict: any unallowed scope refuses; subset: grant the allowed part
    token_ttl: 5m                   # at least 1s, capped by max_token_ttl
    backend: default
    params: {}                      # backend-specific, e.g. vault_role, ssh_principals
```

- A rule must narrow below its registration, or say `all_agents: true` (logged as a warning). Matchers that are
  present but empty are errors. `nickname` can never be matched.
- With no `scope` parameter, `default` applies. If the grant carries a `scope` claim, the request may not exceed it.
- Some policy matches the agent but none lists the resource → `invalid_target`. No policy matches the agent →
  `invalid_grant`. A scope outside `allowed` → `invalid_scope`.

## `identity_providers`, `clients`, `users`, `id_jag`, `cimd`

These sections let clients act for **people**, using Identity Assertion JWT Authorization Grants (ID-JAG), alongside
agents. A policy for people names `identity_provider` instead of `issuer`, and matches `users` (or
`all_users: true`) and optionally `clients`. `cimd` (off by default) also accepts clients named by the URL of a
Client ID Metadata Document. See [People (ID-JAG)](guides/id-jag.md) for every field and rule.

## `entra_people`

Lets a client act for a person signed in with Microsoft Entra ID by exchanging the person's Entra access token (RFC
8693 token exchange) at the token endpoint. Each entry trusts one tenant and the gateway's own Entra application,
binds each calling Entra application (`azp`) to a registered client, and is an identity provider for `users` links
and policies for people. Tokens come from Entra's on-behalf-of flow (`entra` backend, `mode: on_behalf_of`) or from
any other backend for people. See [People signed in with Entra](guides/entra-obo.md).

## `external_policies`, `external_policy`

Optional policy decision points (OpenID AuthZEN or Open Policy Agent), asked after a policy allows a request. They can
only refuse, and every failure refuses. A policy sets `external_policy: <name>` or `none` to override the top-level
default. See [External policy](external-policy.md).

## `external_policies`, `external_policy`

Optional policy decision points (OpenID AuthZEN or Open Policy Agent), asked after a policy allows a request. They can
only refuse, and every failure refuses. A policy sets `external_policy: <name>` or `none` to override the top-level
default. See [External policy](external-policy.md).

## Example

A complete example is in [`examples/config.yaml`](https://github.com/cB-Sigma/wag-gateway/blob/main/examples/config.yaml).
