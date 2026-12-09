# Troubleshooting

Every refusal at the token endpoint is a JSON OAuth error:

```json
{"error": "invalid_grant", "error_description": "no policy allows this agent (an administrator of this authorization server must act)"}
```

- `error_description` ends with **who must act**: "the agent platform must correct the request" (or "the identity
  provider must correct the grant" for an ID-JAG), "the client must correct the request", "an administrator of this
  authorization server must act", or nothing for a transient failure (retry).
- The gateway's log line `token refused` adds a stable **`reason`** code, the `actor`, and the internal `cause`
  (detail never sent to the caller). Search the log by `reason`.
- HTTP status: `400` for most errors, `401` for `invalid_client`, `500` for `server_error`, `503` (with
  `Retry-After`) for `temporarily_unavailable` and for a client metadata document that can't be fetched.

To see what a grant contains and every rule it breaks, without spending it: `wag decode -aud <gateway issuer> grant.jwt`;
to check it against the real issuer's keys exactly as the gateway would: `wag verify`.

## Request errors

| `error` | Description | `reason` | Cause and fix |
| --- | --- | --- | --- |
| `invalid_request` | the request body must be application/x-www-form-urlencoded | `malformed` | Send the form with that `Content-Type`. |
| `invalid_request` | the request body could not be parsed | `malformed` | Body over 64 KiB or not valid form encoding. |
| `invalid_request` | parameter ... is repeated | `malformed` | Each parameter at most once. |
| `invalid_request` | use POST | | `GET` on the token endpoint. |
| `unsupported_grant_type` | only urn:ietf:params:oauth:grant-type:jwt-bearer carrying a Workload Authorization Grant or an ID-JAG is supported | `malformed` | Use `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`. |
| `invalid_request` | the assertion parameter is required | `malformed` | Send the grant as `assertion`. |
| `unsupported_response_type` (at `/authorize`) | this authorization server only accepts Workload Authorization Grants at its token endpoint | | There is no interactive flow; the endpoint exists for clients that require it in metadata. |

## The grant (WAG)

Checked in this order; the first failure is returned.

| `error` | Description | `reason` | Cause and fix |
| --- | --- | --- | --- |
| `invalid_grant` | assertion is empty / ... outside base64url / ... (several wordings) | `malformed` | Not a strict compact JWS, over 16 KiB, invalid JSON, duplicate claim names, or a `jku`/`jwk`/`x5u`/`x5c`/`b64` header. Check with `wag decode`. |
| `invalid_grant` | assertion typ must be oauth-wag+jwt | `typ_invalid` | Wrong `typ` (`JWT` or none is accepted only by a `claude-tag` registration). If the grant is an ID-JAG on a gateway without `identity_providers`: "this authorization server does not accept identity assertion grants (ID-JAG)". |
| `invalid_grant` | the signature algorithm is missing or not allowed / ... not allowed for this issuer | `alg_not_allowed` | `alg` not in the registration's `algorithms` (default `ES256`); never `none` or HMAC. |
| `invalid_grant` | assertion has a crit header, which is not supported | `crit_unsupported` | Remove `crit`. |
| `invalid_grant` | assertion has no iss claim / iss must be a non-empty string | `claim_missing` / `claim_invalid` | Fix the issuer's output. |
| `invalid_grant` | the assertion's issuer is not a trusted workload identity provider | `issuer_unknown` | No registration has this exact `iss`. Compare byte for byte (trailing slash, scheme, case); add a registration. |
| `invalid_grant` | the assertion's tenant is not registered for this issuer | `tenant_unknown` | Shared issuer: no registration pins this tenant value. |
| `invalid_grant` | the assertion matches more than one issuer registration | `issuer_ambiguous` | Registrations of one issuer overlap; pin distinct tenants. |
| `invalid_grant` | assertion kid must be a non-empty string / assertion kid is not a current signing key of the issuer / ... no kid and no (or several) key(s) of the issuer fit its algorithm | `key_not_found` | The `kid` isn't in the issuer's key set. After a rotation the gateway refetches at most every `min_refetch_interval` (30 s); with `jwks_file`, update the file and restart. |
| `invalid_grant` | assertion signature is invalid | `signature_invalid` | Signed with another key (wrong seed in `wag mint`, wrong issuer key), or tampered. |
| `invalid_grant` | sub is required / aud must be ... / exp must be a NumericDate / jti must be a non-empty string / exp must be after iat / ... | `claim_missing` / `claim_invalid` | `sub`, `aud`, `exp`, `iat`, `jti` must be present and well typed (`sub` ≤ 1024 bytes, `jti` ≤ 256). |
| `invalid_grant` | assertion has a cnf claim; proof of possession is not supported | `cnf_unsupported` | Bearer grants only. |
| `invalid_grant` | aud does not identify this authorization server (exactly one audience) | `aud_mismatch` | `aud` must be the gateway's `issuer` exactly, alone (or the token endpoint with `accept_token_endpoint_audience`). Claude Tag with an empty Issuer URL field needs that option. |
| `invalid_grant` | assertion has expired | `expired` | Clocks (NTP), or the grant was held too long. `clock_skew` tolerates 10 s by default. |
| `invalid_grant` | assertion is not yet valid (nbf) / assertion iat is in the future | `not_yet_valid` | Clock skew between issuer and gateway. |
| `invalid_grant` | assertion lifetime exp-iat exceeds ... | `lifetime_exceeded` | Raise the registration's `max_assertion_lifetime` (default 60 s, Claude Tag 10 m, at most 1 h) or issue shorter grants. |
| `invalid_grant` | assertion names an aud_tenant account but none is configured for this issuer / aud_tenant must name an account of this issuer | `aud_tenant_invalid` | Add the value to the registration's `aud_tenants`. |
| `invalid_grant` | sub does not belong to the pinned organization | `agent_not_allowed` | Claude Tag: `sub` must be `wimse://<issuer host>/org/<tenant>/agent/<id>` for the pinned tenant. |
| `invalid_grant` | assertion has already been used (jti replay) | `replay` | Each grant is accepted once. Get a fresh grant. Two instances without a shared Redis would not catch this; see [production](../guides/production.md#several-instances-ha). |
| `temporarily_unavailable` | the issuer's keys could not be obtained; retry later | `keys_unavailable` | The issuer's discovery document or JWK Set can't be fetched (network, TLS, proxy, discovery `issuer` mismatch), or the cached keys are older than `max_stale`. The `cause` in the log says which. A failed fetch is retried at most every `min_refetch_interval`, also after startup if the issuer was down then. |
| `temporarily_unavailable` | replay protection is unavailable; retry later | `replay_unavailable` | Redis unreachable or refusing writes (out of memory with `noeviction`), or the memory cache is full (`replay.memory_capacity`). |
| `temporarily_unavailable` | too many token requests for this workload identity provider; retry later | `internal` | `rate_limit` reached; `Retry-After: 1`. |

## Policy (agents)

| `error` | Description | `reason` | Cause and fix |
| --- | --- | --- | --- |
| `invalid_target` | the resource parameter is required | `resource_missing` | Send `resource`, or set the registration's `default_resource`. |
| `invalid_target` | resource must be an absolute URI without a fragment | `resource_not_allowed` | Fix the `resource` value. |
| `invalid_scope` | scope parameter: ... | `scope_not_allowed` | The `scope` parameter isn't valid RFC 6749 syntax. |
| `invalid_grant` | no policy allows this agent | `agent_not_allowed` | No policy of this registration matches the agent's claims (`workspace`, `agent_id`, `sub`, ...). The log has the agent; compare with `match`. Claude Tag agent ids change when a channel is recreated. |
| `invalid_target` | this agent may not obtain tokens for the requested resource | `resource_not_allowed` | A policy matches the agent, but none lists this resource. Add it to the policy's `resources` (exact string). |
| `invalid_scope` | a requested scope is not allowed for this agent / none of the requested scopes is allowed ... / none of the scopes asserted in the grant is allowed ... / requested scope exceeds the scope asserted in the grant | `scope_not_allowed` | Requested scopes outside `scopes.allowed` (`mode: strict`), or beyond the grant's own `scope` claim. |
| `invalid_grant` | the external policy does not allow this request | `agent_not_allowed` | The PDP said no, or gave an unusable answer (4xx, undefined OPA rule, malformed decision). The log has `external_decision` and `external_request_id`. The grant is not spent. |
| `temporarily_unavailable` | the external policy could not be reached; retry later | `internal` | PDP timeout, connection error, 5xx or 429. |

## People (ID-JAG)

Client authentication comes first: until the client has authenticated, every refusal is `invalid_client`.

| `error` | Description | `reason` | Cause and fix |
| --- | --- | --- | --- |
| `invalid_client` (401) | client authentication is required for this grant | `client_auth_required` | Send `client_secret_basic` or `private_key_jwt`. `wag redeem` needs `-client-id` and `-client-secret-file`. |
| `invalid_client` (401) | client authentication failed | `client_auth_failed` | Unknown client, wrong secret, or a bad client assertion; the log's `cause` has the detail (assertion `aud` must be the gateway's issuer alone, `iss` = `sub` = client id, a fresh `jti`, at most 5 min). For a CIMD client, also any refusal of the grant before the document is fetched (log: `ID-JAG refused before the client's document was fetched`, with `grant_reason`). |
| `invalid_client` (401) | client_secret_post is not supported; use client_secret_basic or private_key_jwt | `client_auth_failed` | Send the secret in HTTP Basic. Secrets are form-encoded before Basic (RFC 6749 2.3.1): hex secrets avoid `+` issues. |
| `invalid_client` (401) | only HTTP Basic client authentication is accepted in the Authorization header / client_id does not match the authenticated client | `client_auth_failed` | Fix the request. |
| `invalid_request` | use exactly one client authentication method / client_id is repeated | `malformed` | Basic and `client_assertion` together, or repeated parameters. |
| `invalid_client` (503) | the client metadata document could not be fetched; retry later | `client_metadata_unavailable` | CIMD: the document host is down, slow, or over the fetch rate limit. |
| `invalid_client` | the client metadata document cannot be fetched / could not be processed, client_id is not the document's, this client_id host is not allowed here, client_id equals an identifier this server trusts, ... | `client_id_invalid`, `client_host_not_allowed`, `client_id_confusable`, `client_metadata_invalid`, `client_id_mismatch`, `client_auth_method_unsupported`, `client_grant_types_unsupported`, `client_auth_unexpected`, `client_assertion_invalid`, `client_assertion_replay` | CIMD document or `client_id` problems; see [CIMD clients](../guides/cimd.md). |
| `temporarily_unavailable` | the client's keys could not be obtained; retry later | `client_auth_unavailable` / `keys_unavailable` | The client's `jwks_uri` is unreachable. |
| `invalid_request` | the actor_token parameter is not supported / DPoP is not supported for this grant yet | `actor_token_unsupported` / `dpop_unsupported` | Don't send them. |
| `invalid_grant` | the grant's typ must be oauth-id-jag+jwt, the grant has expired, the grant has already been used (jti replay), aud must be exactly this authorization server's issuer, the issuer is not a trusted identity provider, the issuer is registered, but not for this tenant, the grant's lifetime exp-iat exceeds ..., cnf (sender-constrained grants) is not supported, ... | as for WAGs | As for WAGs, worded for the identity provider. `aud` must be the gateway's issuer and nothing else; lifetime at most `id_jag.max_assertion_lifetime` (5 m). |
| `invalid_grant` | the grant was issued to another client | `client_mismatch` | The ID-JAG's `client_id` isn't the authenticated client. |
| `invalid_grant` | the grant has no resource claim / the requested resource is not covered by the grant / the grant names a resource this server does not govern | `resource_missing` / `resource_mismatch` / `resource_not_allowed` | `id_jag.require_resource`, a `resource` parameter that the grant doesn't name, or a grant resource that no policy for people lists. |
| `invalid_grant` | sub is too long / scope is not a valid scope string | `claim_invalid` | Fix the identity provider's output. |
| `invalid_target` | the grant names several resources; send the resource parameter to choose one / the resource parameter is required | `resource_missing` | Send `resource`, or set the identity provider's `default_resource`. |
| `access_denied` | this person may not obtain this token with this client | `user_unknown`, `client_not_allowed`, `agent_not_allowed`, `scope_not_allowed`, `resource_not_allowed` | **One answer for every "this person may not"**: the person isn't linked in `users`; the identity provider's `clients`, `subjects`, `sub_prefix` or `claims` filtered them out; no policy for people allows this user with this client, resource or scope; or the external policy said no. The log's `reason` and `cause` tell them apart. |
| `invalid_scope` | a requested scope is not allowed here / none of the grant's scopes is allowed here / requested scope exceeds the grant's scope | `scope_not_allowed` | The identity provider's `scopes` list (or the grant's own `scope`) excludes the requested scopes. Scopes refused by a policy for people read as `access_denied` instead. |
| `temporarily_unavailable` | too many token requests for this identity provider; retry later | `internal` | `rate_limit` reached. |

## People signed in with Entra (token exchange)

See [People signed in with Entra](../guides/entra-obo.md). Client authentication comes first, then a per-client
rate limit, before the Entra token is read. Subject-token refusals start with `subject_token:` and end with "(the
client must correct the request)"; the log line `Entra subject token refused` has the claimed issuer.

| `error` | Description | `reason` | Cause and fix |
| --- | --- | --- | --- |
| `unsupported_grant_type` | only urn:ietf:params:oauth:grant-type:jwt-bearer ... is supported | `malformed` | Token exchange without `entra_people` configured. |
| `invalid_client` (401) | client authentication is required for a token exchange | `client_auth_required` | An Entra token alone is never accepted; authenticate the client too. CIMD clients can't be used. |
| `temporarily_unavailable` | too many token exchanges for this client / ... for this person and client / ... for this identity provider; retry later | `internal` | `entra_client_rate_limit`, the entry's `rate_limit`, or the top-level `rate_limit`. `Retry-After: 1`. |
| `invalid_request` | ID tokens are not accepted ... / subject_token_type must be ... / subject_token is required / requested_token_type must be ... / actor_token is not supported / DPoP is not supported | `malformed`, `actor_token_unsupported`, `dpop_unsupported` | Send the person's Entra **access** token for the gateway's app with `subject_token_type=urn:ietf:params:oauth:token-type:access_token`. |
| `invalid_target` | the resource (or audience) parameter is required / resource and audience name different targets | `resource_missing`, `resource_mismatch` | Send one target: a resource of a policy for people. |
| `invalid_grant` | subject_token: the token's issuer is not a trusted Entra tenant (v1.0 tokens are not accepted) | `issuer_unknown` | `iss` must be `<authority>/<tenant_id>/v2.0` of an entry. A `https://sts.windows.net/...` issuer is a v1.0 token: set `requestedAccessTokenVersion` to 2. |
| `invalid_grant` | subject_token: only v2.0 access tokens are accepted ... | `entra_token_version` | Set `api.requestedAccessTokenVersion` to `2` in the gateway app's manifest. |
| `invalid_grant` | subject_token: aud is not the gateway's Entra application | `entra_audience` | The client got a token for another API (Graph, say). Request a scope of the gateway's app (`api://<app_id>/access_as_user`). |
| `invalid_grant` | subject_token: app-only tokens are not accepted ... / the token carries no delegated scope (scp) / oid and sub must identify a signed-in person | `entra_app_only_token` | A client-credentials token; a person must be signed in. |
| `invalid_grant` | subject_token: ID tokens are not accepted ... / azp must name the calling application ... | `entra_id_token` | An ID token was sent as the subject token. |
| `invalid_grant` | subject_token: guest users are not accepted, or the token lacks the acct claim | `entra_guest` | Add the optional claim `acct` to the gateway app's access tokens; set `allow_guests` to accept guests. |
| `invalid_grant` | subject_token: the token does not carry the gateway's delegated scope | `scope_not_allowed` | `scp` lacks every scope in the entry's `scopes`. |
| `invalid_grant` | subject_token: kid is required / kid is not a current signing key of the tenant / signature is invalid / alg must be RS256 / the token has expired / is not yet valid / iat is missing, invalid or in the future / the token lives longer than 24 hours / tid does not match the issuer's tenant | `key_not_found`, `signature_invalid`, `alg_not_allowed`, `expired`, `not_yet_valid`, `claim_invalid`, `lifetime_exceeded`, `tenant_unknown` | Token problems; check the token and clocks. Applications with custom signing keys can't be used. |
| `temporarily_unavailable` | the Entra tenant's keys could not be obtained; retry later | `keys_unavailable` | The tenant's OpenID Connect metadata or keys can't be fetched. |
| `access_denied` | this person may not obtain this token with this client | `client_mismatch`, `client_not_allowed`, `user_unknown`, ... | **One answer for every "this person may not"**: the token's `azp` isn't bound to this client (the log has `bound_client`), its `azpacr` is below the binding's `min_azpacr`, the person (`oid`) isn't linked, no policy allows it, or the external policy said no. |
| `insufficient_claims` (401) | Entra requires the person to satisfy a Conditional Access policy ... | `claims_challenge` | Entra asked for step-up (MFA, sign-in frequency, ...). `WWW-Authenticate: Bearer error="insufficient_claims", claims="<base64>"`: sign the person in again with the decoded claims as the `claims` parameter, then exchange the new token. Not retried by the gateway. |
| `invalid_grant` | the downstream identity system refused this request | `agent_not_allowed` | Entra refused the on-behalf-of request without a claims challenge: often missing consent (`AADSTS65001`) or an unsupported scope. The log has the AADSTS codes, `trace_id` and `correlation_id`. |
| `temporarily_unavailable` | the downstream identity system is unavailable; retry later | `internal` | Entra returned 5xx or 429, or could not be reached. |

## Backends

| `error` | Description | `reason` | Cause and fix |
| --- | --- | --- | --- |
| `invalid_grant` | the downstream identity system refused this agent (people: ... refused the token request) | `agent_not_allowed` | Vault, Keycloak, Hydra, Entra, AWS STS or Google refused (their 400/401/403, or Entra Agent ID with no mapping). Their error is in the log's `cause`. Usually a trust rule on the other system: Vault role `bound_claims`, a Keycloak link, a Hydra trust relationship, an AWS trust policy, a Google attribute condition or IAM binding, an Entra federated credential. The grant is already spent: get a new one after fixing. |
| `temporarily_unavailable` | the downstream identity system is unavailable; retry later | `internal` | The downstream system is unreachable, timed out (20 s), or answered 5xx/429. |
| `server_error` | token issuance failed | `internal` | The backend returned something the gateway won't pass on: a token outliving the policy's `token_ttl` (Vault role TTLs, Keycloak/Hydra token lifespan without `accept_downstream_lifetime`), a non-Bearer or unexpected scope from an upstream, AWS `InvalidIdentityToken` and similar configuration errors, other 4xx. The log's `cause` says which. |
| `invalid_scope` | (from an upstream backend) | `scope_not_allowed` | None of the granted scopes is within the policy's `upstream_scope`. |

## `POST /ssh/sign`

| Status | `error`: description | Cause and fix |
| --- | --- | --- |
| 405 | `invalid_request`: use POST | |
| 401 | `invalid_token`: a bearer access token from this gateway is required | No `Authorization: Bearer`. |
| 401 | `invalid_token`: the access token is not valid | Not this gateway's token, expired, or signed by a retired key. |
| 401 | `invalid_token`: the access token is about to expire | Less than a second left; get a new token. |
| 400 | `invalid_request`: body must be JSON with public_key and optional principals | Fix the body (no other fields). |
| 400 | `invalid_request`: public_key is required / must be one OpenSSH public key / RSA public keys must be at least 2048 bits / unsupported public key type ... | Use Ed25519, ECDSA or RSA ≥ 2048 (or their security-key variants), not a certificate. |
| 403 | `access_denied`: the access token was not issued for this policy's SSH resource | The token's audience isn't the policy's `ssh_resource`. Ask for a token for that resource. |
| 403 | `access_denied`: the policy that issued this token no longer exists / the agent no longer matches its policy / the person no longer matches the policy / the agent's policy does not allow SSH certificates / ... lists no SSH principals / ... has an invalid ssh_ttl / SSH certificates for people are not configured / policy unavailable | The configuration changed since the token was issued, or the policy has no `ssh_backend`. |
| 403 | `access_denied`: a requested principal is not allowed | `principals` outside the policy's `ssh_principals` (people: their `users[].ssh_principals`). |
| 502 | `server_error`: the certificate authority could not sign the key | Vault refused or failed, or its certificate didn't match (wrong key, principals, type or lifetime). Log: `ssh sign failed`. Check the SSH role (`allowed_users`, `allow_user_key_ids`, `max_ttl`). |

## Configuration errors

`wag-gateway check` (and `serve`) stop at the first error, with a message naming the field. The most common:

| Message (excerpt) | Fix |
| --- | --- |
| `field ... not found in type config....` | A typo or a field from another version: see the [configuration reference](configuration.md). |
| `environment variables not set: [X]` / `... are empty or contain line breaks` | Set the `${X}` variables; empty values are refused on purpose. |
| `match.workspace is empty; remove it or list values` | Present-but-empty matchers are refused. |
| `policy "p": match nothing narrower than the registration ...` | Add a matcher, or `all_agents: true` if you really mean every agent. |
| `signing.key_file is required (signing.generate needs insecure_dev)` | Generate a key with `wag-gateway keygen`. |
| `issuer: "http://..." must be an https URL ...` | Use `https`, or `insecure_dev` for local development only. |
| `keys: set exactly one of discovery, jwks_uri, jwks_file, jwks` | One key source per issuer, identity provider or client. |
| `aws: AWS STS needs ES256 tokens ...` / `gcp: Google Cloud needs ES256 tokens ...` | Use a P-256 signing key (`wag-gateway keygen` default). |
| `aws: token_ttl ... is below STS's minimum session of 15m` | Raise `token_ttl` and `max_token_ttl`. |
| `policy "p": backend "b" does not issue tokens for people` | People need `jwt` (prefixed), `vault` (token mode), `aws`, `gcp` or an upstream with `jwt_bearer`; not `entra`. |
| `a policy for people on backend "b" must set params.X` | Set `vault_role`/`vault_policies`, `aws_role_arn`, `gcp_person_service_account`/`gcp_person_federated_token` or `upstream_scope`. |
| `identity_providers need clients (or cimd)` / `... no policy for people (identity_provider) lists resources` | Complete the ID-JAG set-up. |
| `client secrets must be at least 32 characters` | `openssl rand -hex 32`. |
| `backends of types X and Y both use the audience ...` / `resource ... is the audience of a backend's own credential` | Give each backend its own audience; don't issue gateway tokens for a backend's audience. |

The [configuration reference](configuration.md) lists every rule.
