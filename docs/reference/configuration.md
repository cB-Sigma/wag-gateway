# Configuration reference

Every setting of `wag-gateway`, with its default and the rules the gateway enforces when it loads the file. For
task-oriented, copy-pasteable set-ups, see the [guides](../guides/index.md).

!!! info "This page is checked against the code"
    A test in `internal/docscheck` walks the configuration structs (their `yaml` tags) and fails if a field is
    missing here, if this page lists a field that doesn't exist, or if a default or limit below differs from the
    code's. Another test runs every complete configuration shown anywhere in these docs, and every example's
    `gateway.yaml`, through the same parsing and building as `wag-gateway check`. Both run in `go test ./...`.

## The file

One YAML file, passed with `-config` (or the `WAG_CONFIG` environment variable; default
`/etc/wag-gateway/config.yaml`).

- **Strict.** Unknown fields are errors, and the file must hold a single YAML document.
- **`${VAR}`** is replaced from the environment before parsing, except on comment lines. An unset variable, an empty
  one or one with a line break is an error, so a missing value can never silently remove a restriction.
- **Secrets** are read from files (`*_file` fields), never written inline. Trailing line breaks are trimmed.
- **Environment overrides:** `WAG_LISTEN`, `WAG_ISSUER` and `WAG_LOG_LEVEL` replace `listen`, `issuer` and
  `log_level`.
- **Empty is an error.** A matcher or list that is present but empty (`workspace: []`, `clients:`) is refused rather
  than read as "no restriction".
- **Durations** are Go durations: `90s`, `5m`, `1h`.
- **Names** of issuers, identity providers, backends and external policies use letters, digits, `.`, `_` and `-`,
  at most 64 characters.

Validate a file without serving: `wag-gateway check -config config.yaml` prints `configuration OK` or the first
error. Changes take effect on restart; there is no reload.

## Top level

| Field | Default | Meaning and rules |
| --- | --- | --- |
| `issuer` | required | This gateway's issuer identifier: an `https` URL without query or fragment (`http://` only with `insecure_dev`). Grants must name it in `aud`. A path is allowed (`https://host/oauth2`); every endpoint then lives under it. Characters in the path: letters, digits, `/`, `.`, `_`, `-`. |
| `listen` | `:8080` | Listen address. |
| `token_path` | `/token` | Token endpoint path, relative to the issuer's path. Starts with `/`; letters, digits, `/`, `.`, `_`, `-`. |
| `accept_token_endpoint_audience` | `false` | Also accept the token endpoint URL as a grant's `aud` (Claude Tag when its Issuer URL field is left empty). |
| `clock_skew` | `10s` | Tolerance on `exp`, `nbf`, `iat` of grants and client assertions; at most `60s`. |
| `max_token_ttl` | `10m` | Upper bound for every policy's `token_ttl`; a longer `token_ttl` is cut to it. |
| `max_downstream_token_ttl` | `2h` | Upper bound for tokens whose lifetime a downstream system decides (Entra; upstreams with `accept_downstream_lifetime`). |
| `rate_limit.per_second` | off | Token requests per second, per issuer registration and per identity provider. Over the limit: `temporarily_unavailable` with `Retry-After: 1`. |
| `rate_limit.burst` | `2 × per_second + 1` | Burst for `rate_limit`. |
| `insecure_dev` | `false` | Development only. Allows `http://` agent issuers, key URLs, backend endpoints and PDP URLs, a generated signing key, and backend hosts that aren't the real AWS STS or Google APIs. Identity provider issuers and key URLs may then be `http://` only on `localhost`, `127.0.0.1` or `[::1]`. Logged as a warning at startup. |
| `log_level` | `info` | `debug`, `info`, `warn` or `error`. Logs are JSON lines on stderr. |
| `tls.cert_file` | off | PEM certificate (chain) to serve HTTPS directly. Usually TLS terminates at a proxy instead. |
| `tls.key_file` | off | PEM private key for `tls.cert_file`. |
| `entra_client_rate_limit.per_second` | `50` | Token exchanges (people signed in with Entra) per second per authenticated client, checked before the Entra token is verified. Only with `entra_people`. Can't be disabled. |
| `entra_client_rate_limit.burst` | `100` | Burst for `entra_client_rate_limit`; defaults on its own when only `per_second` is set. |
| `external_policy` | none | Name of the external policy every policy asks, unless it sets its own `external_policy`. Must be in `external_policies` (or `none`). |

## `signing`

The gateway's own keys: they sign its access tokens and the JWTs it presents to downstream systems. Published at
`/jwks.json` with RFC 7638 thumbprints as key ids.

| Field | Default | Meaning and rules |
| --- | --- | --- |
| `signing.key_file` | required | Active PEM private key: P-256 (ES256) or Ed25519 (EdDSA). Generate with `wag-gateway keygen` (`-alg EdDSA` for Ed25519). AWS, Google Cloud and Kubernetes need ES256. |
| `signing.published_key_files` | none | Older keys still published in `/jwks.json` during a rotation. No two files may hold the same key. |
| `signing.generate` | `false` | Generate an in-memory key at startup instead of `key_file`. Needs `insecure_dev`; tokens become unverifiable on restart. |
| `signing.algorithm` | `ES256` | Algorithm of a generated key: `ES256` or `EdDSA`. |

Rotation: make the new key `key_file`, move the old one to `published_key_files`, restart, and remove it once every
token it signed has expired and every downstream system has refetched the key set (see
[Running in production](../guides/production.md#key-rotation)).

## `replay`

Each grant's `jti` (and each client assertion's) may be used once. The cache is mandatory.

| Field | Default | Meaning and rules |
| --- | --- | --- |
| `replay.type` | `memory` | `memory` (one gateway instance only) or `redis` (several instances share it). |
| `replay.memory_capacity` | `1000000` | Maximum live entries in memory. A full cache refuses requests (`temporarily_unavailable`). With `private_key_jwt` clients, each keeps its own store of at least 10,000 entries. |
| `replay.redis.addr` | required for `redis` | `host:port`. |
| `replay.redis.username` | none | Redis ACL user. |
| `replay.redis.password_file` | none | File holding the Redis password. |
| `replay.redis.db` | `0` | Database number. |
| `replay.redis.tls` | `false` | Connect with TLS 1.2 or later (system trust store). |
| `replay.redis.prefix` | none | Prefix for keys, in addition to the shared `oauth-wag:jti:` prefix. |

Run Redis with `maxmemory-policy noeviction`, and keep the instances' clocks NTP-synced. Redis commands are not
retried: a retried "set if absent" could look like a replay.

## `issuers`

One entry per Workload Identity Provider (agent platform) you trust. Never one per agent.

| Field | Default | Meaning and rules |
| --- | --- | --- |
| `issuers[].name` | required | Registration name, unique, used by policies; not `wag`. It appears in tokens as the `<registration>:` prefix of `sub`. |
| `issuers[].issuer` | required (`https://identity.anthropic.com/agents` for `claude-tag`) | The issuer URL, exactly as in grants' `iss`: `https`, no userinfo, query or fragment. |
| `issuers[].profile` | `wag` | `wag` or `claude-tag` ([Claude Tag](../guides/claude-tag.md)). |
| `issuers[].keys.discovery` | | Fetch keys through the issuer's metadata (`/.well-known/openid-configuration` or RFC 8414); its `issuer` must equal this one exactly. |
| `issuers[].keys.jwks_uri` | | Fetch keys from this `https` URL. |
| `issuers[].keys.jwks_file` | | Read a JWK Set from a file (static: no refresh). |
| `issuers[].keys.jwks` | | An inline JWK Set (YAML or JSON). |
| `issuers[].keys.refresh_interval` | `15m` | How often remote keys are refreshed. |
| `issuers[].keys.min_refetch_interval` | `30s` | Minimum time between fetches, including refetches for an unknown `kid` and retries after a failed fetch. |
| `issuers[].keys.max_stale` | `1h` | How long remote keys keep working while the issuer is unreachable (at least `refresh_interval`). After that every grant is refused with `temporarily_unavailable`. |
| `issuers[].algorithms` | `[ES256]` | Allowed signature algorithms: `ES256`, `ES384`, `ES512`, `EdDSA`, `RS256`, `PS256` (RSA keys of 2048 bits or more). Never `none` or HMAC. |
| `issuers[].max_assertion_lifetime` | `60s` (`10m` for `claude-tag`) | Bound on a grant's `exp - iat`; at most `1h`. |
| `issuers[].tenant.claim` | none | Tenant pin: the claim that names the organization. Required, with the same claim name and distinct values, when several registrations share one issuer; must be `tenant` for `claude-tag`. |
| `issuers[].tenant.value` | none | The pinned value of `tenant.claim`. |
| `issuers[].aud_tenants` | none | Accepted `aud_tenant` values. If empty, a grant that carries `aud_tenant` is refused. |
| `issuers[].default_resource` | none | Resource used when a request has none (Claude Tag sends `resource` only if configured). An absolute URI. |

Set exactly one of `keys.discovery`, `keys.jwks_uri`, `keys.jwks_file` and `keys.jwks`. An issuer URL may appear in
`issuers` or in `identity_providers`, never both.

## `backends`

| Field | Default | Meaning and rules |
| --- | --- | --- |
| `backends[].name` | required | Unique name that policies use in `backend`. |
| `backends[].type` | required | `jwt`, `vault`, `openbao`, `entra`, `upstream`, `keycloak`, `hydra`, `aws` or `gcp`. |
| `backends[].config` | none | Type-specific settings: see [Backend configuration](#backend-configuration). |

With no `backends`, there is one backend, `default`, of type `jwt`. If you list any, list `default` yourself when
policies rely on it.

The configuration check also refuses: two backends of different types that sign their JWTs for the same audience; a
`jwt`-backend policy whose resource is such an audience (`api://AzureADTokenExchange`, an upstream's assertion
audience, a Vault login audience, ...); an AWS role reached by several policies when some narrow it with a session
policy and not every backend tags sessions with `policy`; people and agents sharing an AWS role or a Google Cloud
service account; a Google workload identity pool used by both a federated-token and an impersonating backend.

## `policies`

Rules are checked in order. For agents, the first rule that matches the agent **and** lists the requested resource
wins.

| Field | Default | Meaning and rules |
| --- | --- | --- |
| `policies[].name` | required | Unique. Appears in tokens (`wag.policy`, `idjag.policy`) and logs. |
| `policies[].issuer` | | The registration (from `issuers`) this policy is for: a policy for agents. |
| `policies[].identity_provider` | | The identity provider (from `identity_providers`) this policy is for: a policy for people. Set `issuer` or `identity_provider`, not both. |
| `policies[].match.workspace` | | Agents: grant's `workspace` is one of these. |
| `policies[].match.agent_id` | | Agents: grant's `agent_id` is one of these. |
| `policies[].match.sub` | | Agents: grant's `sub` is one of these. |
| `policies[].match.sub_prefix` | | Agents: grant's `sub` starts with one of these. |
| `policies[].match.aud_tenant` | | Agents: grant's `aud_tenant` is one of these. |
| `policies[].match.claims` | | Agents: for each claim name, the grant's string claim equals one of the values, or its array-of-strings claim contains one. `nickname` can never be matched. |
| `policies[].match.all_agents` | `false` | Agents: every agent of the registration. Must be the only matcher; logged as a warning. |
| `policies[].match.users` | | People: local user names from `users`. |
| `policies[].match.all_users` | `false` | People: every user linked to the identity provider. Not with `users`. |
| `policies[].match.clients` | any | People: client ids (from `clients`, or `cimd` document URLs) that may act for them. |
| `policies[].resources` | required | RFC 8707 resources (absolute URIs without fragment) the tokens are for. For people, these are the only resources an ID-JAG may name. |
| `policies[].scopes.allowed` | none | Scopes the policy can grant. |
| `policies[].scopes.default` | none | Granted when the request asks for none (and the grant asserts none). Must be within `allowed`. |
| `policies[].scopes.mode` | `strict` | `strict`: any requested scope outside `allowed` refuses the request. `subset`: grant the allowed part. |
| `policies[].token_ttl` | `5m` | Token lifetime; at least `1s`, cut to `max_token_ttl`. Some backends bound it further (AWS: 15m–12h). |
| `policies[].backend` | `default` | Which backend issues the token. |
| `policies[].params` | none | Backend-specific string values: see [Policy params](#policy-params). |
| `policies[].external_policy` | the top-level `external_policy` | A name from `external_policies`, or `none`. |

Rules for policies for agents: all listed matchers must match; within one, any value. A policy must narrow below its
registration (one of `workspace`, `agent_id`, `sub`, `sub_prefix`, `aud_tenant`, `claims`) or say
`all_agents: true`. Policies for people list `users` or `all_users`, and can't use agent matchers; policies for agents
can't use `users`, `clients` or `all_users`.

Scopes: a requested scope must also be in the grant's `scope` claim when the grant has one. With no `scope`
parameter, the grant's scopes that the policy allows are granted; with neither, `scopes.default`.

### Policy params

| Param | Backend | Meaning |
| --- | --- | --- |
| `vault_role` | `vault` (`auth.method: jwt`) | JWT auth role for this policy. Required on policies for people. |
| `vault_policies` | `vault` (approle/kubernetes) | Comma-separated Vault policies for child tokens. Required on policies for people. |
| `ssh_backend` | any (usually `jwt`) | Name of a `vault` backend in `ssh` mode: tokens from this policy may get SSH certificates at `POST /ssh/sign`. |
| `ssh_resource` | with `ssh_backend` | The policy resource dedicated to SSH; only tokens for it may sign. Must be one of `resources`. |
| `ssh_principals` | with `ssh_backend` | Comma-separated principals. Required for agents; refused for people (they use `users[].ssh_principals`). |
| `ssh_ttl` | with `ssh_backend` | Certificate lifetime (at least `1s`), also capped by the backend's `ssh.max_ttl` and the access token's expiry. |
| `entra_scope` | `entra` | App and agent_id modes: Entra scope; default `<resource>/.default`. `on_behalf_of` mode: required; the downstream API's delegated scopes, separated by single spaces, sent to Entra whatever resource the policy matched (one `entra_scope` serves every resource the policy lists). `offline_access`, `openid`, `profile`, `email` and scopes of the gateway's own application (`<client_id>/...`, `api://<client_id>/...`, `config.app_id_uris`) are refused. |
| `upstream_scope` | `upstream`, `keycloak`, `hydra` | Space-separated ceiling on the scope sent upstream. Required on policies for people. |
| `aws_role_arn` | `aws` | Role for this policy (overrides `role_arn`). Required on policies for people. |
| `aws_session_policy` | `aws` | Inline session policy (JSON object, at most 2048 bytes). Not with `output: web_identity_token`. |
| `aws_policy_arns` | `aws` | Comma-separated managed policy ARNs (at most 10) as session policies. Not with `output: web_identity_token`. |
| `gcp_service_account` | `gcp` (impersonating) | Service account for this policy's agents. |
| `gcp_scopes` | `gcp` (impersonating) | Space- or comma-separated Google OAuth scopes. |
| `gcp_person_service_account` | `gcp` (impersonating) | Service account for this policy's people. Required on policies for people; refused on policies for agents. |
| `gcp_person_federated_token` | `gcp` (`return_federated_token`) | Must be `"true"` on a policy for people; refused on policies for agents. |

Unknown params are refused on `aws`, `gcp`, upstream backends and `entra` in `on_behalf_of` mode.

## `identity_providers`

Enterprise identity providers whose ID-JAGs (a client acting for a person) are trusted. See
[People (ID-JAG)](../guides/id-jag.md).

| Field | Default | Meaning and rules |
| --- | --- | --- |
| `identity_providers[].name` | required | Unique across `issuers` and `identity_providers`, ignoring case. |
| `identity_providers[].issuer` | required | Issuer URL: `https` (`http` on loopback with `insecure_dev`). |
| `identity_providers[].keys.discovery` | | As for `issuers`. |
| `identity_providers[].keys.jwks_uri` | | As for `issuers`. |
| `identity_providers[].keys.jwks_file` | | As for `issuers`. |
| `identity_providers[].keys.jwks` | | As for `issuers`. |
| `identity_providers[].keys.refresh_interval` | `15m` | As for `issuers`. |
| `identity_providers[].keys.min_refetch_interval` | `30s` | As for `issuers`. |
| `identity_providers[].keys.max_stale` | `1h` | As for `issuers`. |
| `identity_providers[].algorithms` | `[RS256, ES256]` | Allowed signature algorithms. |
| `identity_providers[].multi_tenant` | `false` | The issuer is shared by many tenants; requires `tenant`. Without it, a grant with a `tenant` claim is refused. |
| `identity_providers[].tenant` | none | With `multi_tenant`: the `tenant` claim value this entry trusts. |
| `identity_providers[].aud_tenants` | none | Accepted `aud_tenant` values. |
| `identity_providers[].max_assertion_lifetime` | `id_jag.max_assertion_lifetime` | Bound on `exp - iat` for this provider; at most `1h`. |
| `identity_providers[].trust_email` | `false` | Allow `users` links by email; the grant must carry `email_verified: true`. |
| `identity_providers[].email_verified_by_issuer` | `false` | With `trust_email`, only on a Claude issuer (`https://identity.anthropic.com/issuers/<id>`): links by email match when the assertion has no `email_verified` claim. Claude-issued assertions (Claude's Enterprise Managed Auth) name the address of the person's Claude account and carry none. An explicit `email_verified: false` is still refused. Link only addresses you have verified belong to that person. |
| `identity_providers[].clients` | any client | Clients that may present this provider's grants. Each must be in `clients` (or a `cimd` URL). |
| `identity_providers[].subjects` | any | Only these subjects. |
| `identity_providers[].sub_prefix` | any | Only subjects with this prefix. |
| `identity_providers[].claims` | none | Required claim values, as `match.claims`. |
| `identity_providers[].scopes` | any | Scopes its grants may carry. Policies for people of this provider must stay within them. |
| `identity_providers[].default_scope` | none | Scope granted when a grant has none. |
| `identity_providers[].default_resource` | none | Resource used when a grant names none; must be a resource of a policy for people. |

Every list, `sub_prefix`, `tenant`, `default_scope` and `default_resource` that is present must have a value.
Configuring `identity_providers` requires `clients` (or `cimd`), and at least one policy for people.

## `clients`

OAuth clients that present ID-JAGs. A client authenticates with exactly one method.

| Field | Default | Meaning and rules |
| --- | --- | --- |
| `clients[].client_id` | required | Unique, at most 255 characters, no surrounding spaces; may not start with `wag:`, equal an issuer, or (with `cimd`) be a URL that `cimd` would accept. |
| `clients[].auth_method` | required | `client_secret_basic` or `private_key_jwt`. `client_secret_post` is not accepted. |
| `clients[].secret_file` | | `client_secret_basic`: file holding a secret of at least 32 characters (`openssl rand -hex 32`). |
| `clients[].keys.discovery` | | Not available for clients. |
| `clients[].keys.jwks_uri` | | `private_key_jwt`: the client's key set URL. |
| `clients[].keys.jwks_file` | | `private_key_jwt`: the client's key set in a file. |
| `clients[].keys.jwks` | | `private_key_jwt`: the client's key set inline. |
| `clients[].keys.refresh_interval` | `15m` | As for `issuers`. |
| `clients[].keys.min_refetch_interval` | `30s` | As for `issuers`. |
| `clients[].keys.max_stale` | `1h` | As for `issuers`. |
| `clients[].algorithms` | `[ES256]` | `private_key_jwt` algorithms: `ES256`, `ES384`, `ES512`, `RS256`, `PS256`, `EdDSA`. |

Client assertions name the gateway's issuer identifier (not the token endpoint) as their only `aud`.

## `users`

Local users and the people linked to them. Nobody is linked by default.

| Field | Default | Meaning and rules |
| --- | --- | --- |
| `users[].name` | required | 1–64 of `a-z 0-9 . _ -`, starting with a letter or digit; unique; not `gateway`. It is the `sub` of the person's tokens. |
| `users[].links[].identity_provider` | required | An identity provider name. |
| `users[].links[].subject` | | The person's `sub` at that identity provider. |
| `users[].links[].email` | | Link by verified email instead (identity provider needs `trust_email`). Compared case-insensitively. Requires `pseudonym_key_file`. |
| `users[].ssh_principals` | the user name | SSH principals of the person's certificates. No commas or spaces. |
| `pseudonym_key_file` | none | Secret that keys the id of an email link (HMAC-SHA256), which tokens and downstream claims carry instead of the address. Required when any user is linked by `email`. At least 32 random bytes (one trailing newline is ignored, at most 64 KiB). A regular file with no access for others and no group write: mode `600`, owned by the gateway's user. Group read is allowed only on Linux, when the gateway's process is in the file's group and the file has no POSIX access ACL; this is a Kubernetes Secret mount with `securityContext.fsGroup` (the image runs as non-root, uid 65532, so set `fsGroup`, and `defaultMode: 0440` or `0400`; the default `0644` is refused). The same on every instance and across restarts: changing it changes the ids, so tokens issued before stop getting SSH certificates. Create one with `(umask 077; head -c 32 /dev/urandom \| base64 > pseudonym.key)`. Other kinds of ACL (macOS, the BSDs, NFSv4) aren't checked: don't use them to share the key. On Windows the mode isn't checked: restrict the file with its ACL. |

A link names a subject or an email, not both. A user needs at least one link; the same subject or email may not be
linked to two users.

## `id_jag`

| Field | Default | Meaning and rules |
| --- | --- | --- |
| `id_jag.require_resource` | `false` | Refuse ID-JAGs without a `resource` claim. |
| `id_jag.max_assertion_lifetime` | `5m` | Bound on an ID-JAG's `exp - iat`; at most `1h`. |
| `id_jag.max_client_assertion_lifetime` | `5m` | Bound on `private_key_jwt` client assertions; at most `15m`. |

## `cimd`

Clients named by the URL of a Client ID Metadata Document, instead of being registered. Off by default; any other
`cimd` setting without `enabled: true` is an error. See [CIMD clients](../guides/cimd.md).

| Field | Default | Meaning and rules |
| --- | --- | --- |
| `cimd.enabled` | `false` | Accept document clients (for ID-JAGs, with `private_key_jwt` only). |
| `cimd.allowed_hosts` | required | Hosts of accepted `client_id` (and `jwks_uri`) URLs: exact names or `*.example.com` (two labels or more after `*.`); may not cover the gateway's own host. |
| `cimd.allow_query` | `false` | Allow a query in `client_id` URLs. |
| `cimd.allow_loopback` | `false` | Allow `http://localhost` clients; needs `insecure_dev`. |
| `cimd.max_document_bytes` | `5120` | Maximum document size. |
| `cimd.fetch_timeout` | `5s` | Timeout of a document or key set fetch. |
| `cimd.min_cache_ttl` | `5m` | Lower bound on how long a document is cached (its `Cache-Control: max-age` within these bounds). |
| `cimd.max_cache_ttl` | `24h` | Upper bound on document caching. |
| `cimd.denied_clients` | none | Document clients to refuse (revocation). Each must be a `client_id` that `cimd` would otherwise accept. |
| `cimd.rate_limit.per_second` | `5` | Document and key set fetches per second per host (ten times that in total). |
| `cimd.rate_limit.burst` | `20` | Burst for `cimd.rate_limit`. |

## `entra_people`

Microsoft Entra tenants whose signed-in people a client may act for by exchanging the person's Entra access token
(RFC 8693 token exchange). Each entry is an identity provider for `users` links and policies for people. See
[People signed in with Entra](../guides/entra-obo.md).

| Field | Default | Meaning and rules |
| --- | --- | --- |
| `entra_people[].name` | required | Identity provider name for links and policies. Unique across `issuers`, `identity_providers` and `entra_people`; letters, digits, `.`, `_`, `-`. |
| `entra_people[].tenant_id` | required | The tenant's GUID (not `common`, `organizations` or `consumers`). Tokens must carry it as `tid` and in `iss`. |
| `entra_people[].authority` | `https://login.microsoftonline.com` | `https` URL without a path (`http` only on loopback with `insecure_dev`). The issuer is `<authority>/<tenant_id>/v2.0`; it may not be an `issuers` or `identity_providers` issuer. |
| `entra_people[].app_id` | required | The gateway's Entra application (client) id, a GUID: the `aud` of accepted tokens. |
| `entra_people[].keys.discovery` | `true` when no key source is set | The tenant's v2.0 OpenID Connect metadata. |
| `entra_people[].keys.jwks_uri` | | As for `issuers`. |
| `entra_people[].keys.jwks_file` | | As for `issuers`. |
| `entra_people[].keys.jwks` | | As for `issuers`. |
| `entra_people[].keys.refresh_interval` | `15m` | As for `issuers`. |
| `entra_people[].keys.min_refetch_interval` | `30s` | As for `issuers`. |
| `entra_people[].keys.max_stale` | `1h` | As for `issuers`. |
| `entra_people[].clients[].azp` | required | A calling Entra application's client id (GUID), once per entry, never `app_id`. |
| `entra_people[].clients[].client_id` | required | The registered client (not a CIMD client) that alone may present that application's tokens. |
| `entra_people[].clients[].min_azpacr` | `1` | Weakest `azpacr` accepted: `0` public client, `1` secret, `2` certificate. `0` must be set explicitly. |
| `entra_people[].scopes` | any | The token's `scp` must contain one of these (the gateway app's delegated scope, e.g. `access_as_user`). |
| `entra_people[].trust_email` | `false` | Also link users by `email`, only for members' tokens with `xms_edov: true`. |
| `entra_people[].allow_guests` | `false` | Accept guests (`acct` `1`, or no `acct`). Off: only members (`acct` `0`); guests are never linked by email. |
| `entra_people[].rate_limit.per_second` | `1` | Token exchanges per second per person and client. |
| `entra_people[].rate_limit.burst` | `10` | Burst for the per-person limit. |

## `external_policies`

Policy decision points asked after a gateway policy allows a request. They can only refuse. See
[External policy](../external-policy.md).

| Field | Default | Meaning and rules |
| --- | --- | --- |
| `external_policies[].name` | required | Unique; not `none`. |
| `external_policies[].type` | required | `authzen` or `opa`. |
| `external_policies[].url` | required | `https` (`http` with `insecure_dev`), no userinfo, query or fragment, a plain path. AuthZEN: the base URL; OPA: a rule, `https://opa:8181/v1/data/<package>/<rule>`. |
| `external_policies[].timeout` | `2s` | Per decision; at most `10s`. |
| `external_policies[].bearer_token_file` | none | File holding a token sent as `Authorization: Bearer`. Must be readable and not empty. |
| `external_policies[].ca_file` | system roots | PEM CA certificates to trust for the PDP. |
| `external_policies[].cert_file` | none | mTLS client certificate (with `key_file`). |
| `external_policies[].key_file` | none | mTLS client key (with `cert_file`). |
| `external_policies[].cache_ttl` | off | Cache "allow" decisions for identical requests; at most `60s`. "Deny" is never cached. |
| `external_policies[].max_concurrent` | `64` | Requests in flight to this PDP, `1` to `1024`. A request that finds no free slot within `timeout` is refused like an unreachable PDP (`503` for agents). With `cache_ttl`, identical requests in flight share one answer. |

## Backend configuration

Settings under `backends[].config`, by `type`. The backend pages explain each one in context.

### `jwt`

The gateway's own RFC 9068 access tokens ([Own JWT](../backends/jwt.md)).

| Field | Default | Meaning and rules |
| --- | --- | --- |
| `config.subject` | `prefixed` | `prefixed`: `sub` is `<registration>:<agent sub>`. `original`: the grant's `sub` (only if every issuer's subjects are globally unique); can't serve policies for people. |

### `vault`, `openbao`

Vault or OpenBao tokens, or SSH certificates ([Vault / OpenBao](../backends/vault.md), [SSH](../backends/ssh.md)).

| Field | Default | Meaning and rules |
| --- | --- | --- |
| `config.address` | required | `https` URL (`http` with `insecure_dev`). |
| `config.namespace` | none | Vault Enterprise / HCP namespace. |
| `config.ca_file` | system roots | PEM CA certificates for Vault's TLS. |
| `config.mode` | `token` | `token` (Vault tokens; serves people too) or `ssh` (certificates through `POST /ssh/sign`). |
| `config.auth.method` | required | `jwt` (a login JWT the gateway signs), `approle` or `kubernetes`. |
| `config.auth.mount` | the method name | Auth mount path. |
| `config.auth.role` | | Auth role. Required for `jwt` and `kubernetes`. Policies may override it with `params.vault_role` (jwt). |
| `config.auth.audience` | `vault` | Audience of per-agent and per-person login JWTs; a plain name without `:`. |
| `config.auth.gateway_audience` | `vault-gateway` | Audience of the gateway's own login JWT (ssh mode with jwt); must differ from `audience`. |
| `config.auth.role_id_file` | | `approle`: file with the role id. |
| `config.auth.secret_id_file` | | `approle`: file with the secret id. |
| `config.auth.token_file` | `/var/run/secrets/kubernetes.io/serviceaccount/token` | `kubernetes`: service account token. |
| `config.token.role` | | Token role for child tokens; required in token mode with `approle` or `kubernetes`. |
| `config.token.policies` | none | Default Vault policies of child tokens; `params.vault_policies` overrides. |
| `config.ssh.mount` | `ssh` | SSH secrets engine mount (ssh mode). |
| `config.ssh.role` | | SSH role; required in ssh mode. |
| `config.ssh.max_ttl` | `10m` | Cap on certificate lifetimes. |

### `entra`

Microsoft Entra ID tokens for agents, or on behalf of people signed in with Entra ([Entra ID](../backends/entra.md),
[People signed in with Entra](../guides/entra-obo.md)).

| Field | Default | Meaning and rules |
| --- | --- | --- |
| `config.tenant_id` | required | Entra tenant id. |
| `config.authority` | `https://login.microsoftonline.com` | `https` URL. |
| `config.client_id` | required | The app registration (app mode), agent identity blueprint (agent_id mode), or the gateway's own application (`on_behalf_of`; the `entra_people` entry's `app_id`). |
| `config.mode` | `app` | `app` (one shared identity), `agent_id` (per-agent Entra Agent ID; experimental) or `on_behalf_of` (people signed in with Entra only; its policies must name the `entra_people` entry with the same tenant, authority and app). |
| `config.credential.source` | required | `self` (a JWT the gateway signs), `managed_identity` or `file`. |
| `config.credential.subject` | `urn:wag-gateway:backend:<name>` | `self`: subject of the gateway's assertion (the federated credential's subject). |
| `config.credential.managed_identity_client_id` | none | `managed_identity`: a user-assigned identity. |
| `config.credential.token_file` | `$AZURE_FEDERATED_TOKEN_FILE` | `file`: the federated token (AKS workload identity). |
| `config.credential.imds_endpoint` | `http://169.254.169.254/metadata/identity/oauth2/token` | `managed_identity`: the IMDS endpoint (tests). |
| `config.agents[].registration` | required | agent_id mode: the registration of the agent. |
| `config.agents[].agent_id` | | The agent's `agent_id` (set this or `sub`). |
| `config.agents[].sub` | | The agent's `sub` (set this or `agent_id`). |
| `config.agents[].agent_identity_id` | required | The Entra agent identity's id. |
| `config.obo_cache_size` | `10000` | `on_behalf_of`: entries of the in-memory cache of on-behalf-of tokens (per presented token, person, client, app, policy, resource and scope); `-1` disables it. |
| `config.app_id_uris` | none | `on_behalf_of`: the gateway application's custom identifier URIs (no trailing slash), refused in `params.entra_scope`. |

### `upstream`, `keycloak`, `hydra`

Another OAuth server's token, with the gateway as its confidential client ([Keycloak / Ory Hydra](../backends/upstream.md)).

| Field | Default | Meaning and rules |
| --- | --- | --- |
| `config.token_endpoint` | required | `https` URL (`http` with `insecure_dev`). |
| `config.grant` | `jwt_bearer` | `jwt_bearer` (per-agent or per-person assertion; serves people) or `client_credentials` (one shared identity; agents only). |
| `config.client_id` | required | The gateway's client at the upstream. |
| `config.client_auth` | `client_secret_basic` | `client_secret_basic`, `client_secret_post`, `private_key_jwt` (signed with the gateway's key) or `none` (not with `client_credentials`). |
| `config.client_secret_file` | | Required for `client_secret_*`; must not be empty. |
| `config.assertion.audience` | the token endpoint | Audience of the re-signed assertion. Keycloak: the realm's issuer. |
| `config.assertion.lifetime` | `60s` | At most `5m`. |
| `config.assertion.typ` | `JWT` | `typ` header of the assertion. |
| `config.send_resource` | `false` | Send `resource` upstream. |
| `config.scope` | the granted scopes | Scope sent upstream for agents. |
| `config.audience` | none | Sent as Keycloak's `audience` parameter. |
| `config.accept_downstream_lifetime` | `false` | Pass through tokens that outlive `token_ttl` (up to `max_downstream_token_ttl`), logged. |
| `config.extra_scopes_allowed` | none | Scopes the upstream may add on its own (Keycloak default client scopes). Not a scope any policy grants; not `offline_access`. |

### `aws`

Temporary AWS credentials through STS `AssumeRoleWithWebIdentity` ([AWS](../backends/aws.md)). Needs an ES256
signing key.

| Field | Default | Meaning and rules |
| --- | --- | --- |
| `config.sts_endpoint` | `https://sts.<region>.amazonaws.com`, or `https://sts.amazonaws.com` | Must be an AWS STS host (global, regional, FIPS, dual-stack, VPC endpoint, China) unless `insecure_dev`. |
| `config.region` | none | e.g. `eu-west-1`; picks the regional endpoint. |
| `config.audience` | `sts.amazonaws.com` | Audience of the web identity token: a client id of the IAM OIDC provider. |
| `config.role_arn` | none | Default role for agents (never used for people). A policy can set `params.aws_role_arn`. |
| `config.output` | `credentials` | `credentials` or `web_identity_token` (the agent calls STS itself). |
| `config.session_tags` | none | Session tags: `workspace`, `agent_id`, `registration`, `tenant` (agents), `user`, `client`, `identity_provider` (people), `policy` (both). The role's trust policy must allow `sts:TagSession`. |
| `config.transitive_tags` | `false` | Mark the session tags transitive (role chaining). |

### `gcp`

Google Cloud tokens through Workload Identity Federation ([Google Cloud](../backends/gcp.md)). Needs an ES256 signing
key.

| Field | Default | Meaning and rules |
| --- | --- | --- |
| `config.workload_identity_provider` | required | `projects/<number>/locations/global/workloadIdentityPools/<pool>/providers/<provider>`. |
| `config.audience` | `https://iam.googleapis.com/<workload_identity_provider>` | Audience of the gateway's JWT. |
| `config.service_account` | none | Default service account agents impersonate. |
| `config.return_federated_token` | `false` | Return the federated token instead of impersonating. Excludes `service_account`. |
| `config.allow_lifetime_extension` | `false` | Allow `token_ttl` above 1h (up to 12h) when impersonating; needs Google's organization policy. |
| `config.scopes` | `[https://www.googleapis.com/auth/cloud-platform]` | Scopes of the service account's token. Not with `return_federated_token`. |
| `config.google_subject_claim` | `sub` | `sub` or `wag_subject_hash` (for subjects over 127 bytes). |
| `config.shared_with_agents` | `false` | Let this backend's pool serve agents and people; only after the shared-pool hardening. |
| `config.sts_endpoint` | `https://sts.googleapis.com/v1/token` | Override (Google hosts or `*.p.googleapis.com` unless `insecure_dev`). |
| `config.iam_credentials_endpoint` | `https://iamcredentials.googleapis.com` | Override, same rule. |

## A complete example

```yaml
issuer: https://wag.example.com
listen: ":8080"
log_level: info

signing:
  key_file: /run/secrets/wag-signing-key.pem
  # published_key_files: [/run/secrets/wag-signing-key-old.pem]

replay:
  type: redis
  redis:
    addr: redis.internal:6379
    password_file: /run/secrets/redis-password
    tls: true

rate_limit: {per_second: 50, burst: 100}

issuers:
  - name: acme
    issuer: https://identity.anthropic.com/issuers/iss_abcdefghijklmnopqrstuv
    keys: {discovery: true}
    max_assertion_lifetime: 60s

backends:
  - name: default
    type: jwt

policies:
  - name: acme-ticket-triage
    issuer: acme
    match:
      workspace: [wrkspc_01JwQvzr7rXLA5AGx3HKfFUJ]
    resources: [https://mcp.example.com/mcp]
    scopes:
      allowed: [tickets:read, comments:write]
      default: [tickets:read]
    token_ttl: 5m
```

The [guides](../guides/index.md) have a complete configuration for each scenario, and
[`examples/config.yaml`](https://github.com/cB-Sigma/wag-gateway/blob/main/examples/config.yaml) is another.
