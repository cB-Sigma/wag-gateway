# Security model

wag-gateway is an authorization server: a mistake in it lets the wrong agent in. These are the properties it keeps,
and where it is stricter than the draft.

## Trust

- **Issuers are trusted only by configuration**, once per Workload Identity Provider. A request never creates trust.
- **Exactly one registration per grant.** Registrations that share an issuer must pin a tenant (same claim, distinct
  values). A grant that matches none or more than one is refused.
- **Keys only from the registration**: an inline JWK Set, a configured `jwks_uri`, or the issuer's own discovery
  document whose `issuer` equals the registration byte for byte. Header `jku`, `jwk`, `x5u`, `x5c` are refused
  outright. Fetches are HTTPS-only, size- and time-bounded, rate-limited on unknown `kid`, and stale keys stop working
  after `max_stale`.
- **Key sets are read strictly** (the shared oauth-wag rules): member names exactly as registered, duplicates
  refused, `use` other than `sig` or `key_ops` without `verify` skipped, RSA keys limited to 2048-4096 bits. A key
  published *with* its private members is used for its public part, as every oauth-wag implementation does. If an
  issuer ever publishes a private key, anyone can mint its grants: remove that registration until the issuer rotates.
- **Signatures are checked with Go's standard library** over the exact signing input: the key must fit the algorithm
  (ES256/384/512 curve, Ed25519, RSA for RS256/PS256), ECDSA signatures are fixed-size `r||s`, RSA signatures are
  exactly the modulus length, and PS256 uses a 32-byte salt.
- **Agents are `(issuer, pinned tenant, sub)`**, never `sub` alone. `nickname` is never used for anything but logs.

## Every grant

| Check | Refusal |
| --- | --- |
| strict compact JWS, strict base64url, I-JSON header and claims (UTF-8, no lone surrogates, finite numbers, no duplicate names at any depth, depth ≤ 32), at most 16 KiB | `malformed` |
| `typ` is `oauth-wag+jwt` (ASCII case-insensitive, `application/` optional); `JWT` or absent only for the Claude Tag profile, decided after the issuer match | `typ_invalid` |
| `alg` in the registration's allow-list; never `none` or HMAC | `alg_not_allowed` |
| no `crit`, no `b64` | `crit_unsupported` / `malformed` |
| issuer and tenant match one registration | `issuer_unknown` / `tenant_unknown` / `issuer_ambiguous` |
| `kid` names a published key whose type and `alg` fit | `key_not_found` |
| signature | `signature_invalid` |
| `sub`, `aud`, `exp`, `iat`, `jti` present and well typed | `claim_missing` / `claim_invalid` |
| no `cnf` (proof of possession is not specified yet) | `cnf_unsupported` |
| `aud` is this server (string or one-element array; longer arrays refused) | `aud_mismatch` |
| `exp`, `nbf`, `iat` within skew (default 10 s, at most 60 s); `exp - iat` ≤ max lifetime | `expired` / `not_yet_valid` / `lifetime_exceeded` |
| `aud_tenant` rules | `aud_tenant_invalid` |
| a policy matches the agent, the resource, the scopes | `agent_not_allowed` / `resource_*` / `scope_not_allowed` |
| `jti` not seen before, recorded until `exp + skew` | `replay` |

The order is fixed and shared with the [oauth-wag](https://github.com/cB-Sigma/oauth-wag) test vectors; all 271
cases run in wag-gateway's CI. The `jti` is
consumed only after policy approves, so a refused request does not burn it, and two presentations of one grant never
both succeed.

## Fails closed

Unknown issuer, ambiguous match, unreachable or stale keys, a replay cache error, a policy gap, a downstream
failure: each refuses the request. Infrastructure failures return `temporarily_unavailable` (503 with
`Retry-After`) rather than `invalid_grant`, because a retry may work.

## Policy cannot silently widen

- A rule must narrow below its registration (workspace, agent id, sub, aud_tenant or a claim) or say
  `all_agents: true`, which is logged at startup.
- Matchers that are present but empty, and environment variables that are empty or contain line breaks, are
  configuration errors.
- A Claude Tag registration must pin the `tenant` claim and the `sub` must carry that organization's prefix.

## Tokens

- No refresh tokens. Access tokens are audience-restricted to the requested resource.
- Lifetimes are the policy's `token_ttl` (capped by `max_token_ttl`). A backend that would issue longer-lived tokens
  is refused, except where the downstream decides lifetimes (Entra, Keycloak, Hydra), which is logged.
- The raw grant is never forwarded. Backends authenticate as the gateway and re-sign what they need.

## People (ID-JAG)

- **The grant's `typ` alone decides the profile.** An ID-JAG must say `oauth-id-jag+jwt`; a WAG never passes as an
  ID-JAG, nor the reverse.
- **The client authenticates before the grant is read** (`client_secret_basic` with secrets of at least 32
  characters compared as SHA-256 digests in constant time, or `private_key_jwt`). Client assertions must name the
  client in `iss` and `sub`, name only this gateway's issuer identifier in `aud` (never its token endpoint), live at most 5 minutes by default (15 at most), carry a `jti` accepted once, and
  have a `typ` that is absent, `JWT` or `client-authentication+jwt`. A grant or access token is never accepted as a
  client assertion.
- **The grant must name the authenticated client** in `client_id`, and only this gateway in `aud`.
- **People are linked explicitly** by subject at a named identity provider. Email links need `trust_email` on the
  identity provider and `email_verified: true` in the grant. Tokens and downstream claims record an id of the email
  link, never the address: an HMAC-SHA256 keyed by `pseudonym_key_file`, a secret only the gateway holds. An unlinked person is refused without saying whether the
  person exists.
- **Tokens for people cannot be mistaken for agents' tokens.** `sub` is a local user name, which never contains `:`
  (AWS: `person@<identity provider>:<user>`; `@` is never in a registration name).
  `act` names the client. `protectedresource` refuses these tokens unless `AcceptPeople` is set. Only backends that
  support people can serve policies for people.

## People signed in with Entra

- **The client authenticates first**, as for ID-JAG; an Entra token alone is never accepted, and ID tokens are refused
  by type and by shape.
- **Only delegated v2.0 access tokens of a configured tenant for the gateway's own application** are accepted:
  signature by the tenant's keys (RS256, by `kid`), exact `iss`, `tid`, `aud` = the gateway's app id, `ver` 2.0, a
  non-empty `scp`; app-only tokens are refused.
- **The calling Entra application (`azp`) is bound to one client**, with a minimum `azpacr` (default: no tokens
  obtained by public clients); a client can't present another application's tokens. Members only unless
  `allow_guests`. People are linked by `(tid, oid)`, by email only for members with `trust_email` and a
  verified-domain email. Tokens living more than 24 hours are refused.
- **Rate limits** apply per client before the token is verified, then per person and client, then per tenant.
- **On-behalf-of tokens are fixed per policy** (`params.entra_scope`, never `offline_access`), cached per person,
  client, calling application, target and presented token (so a new sign-in is always evaluated by Entra), and never
  outlive the presenting token in the cache. They are bearer tokens returned
  to the client, which Microsoft discourages; see the [guide](guides/entra-obo.md).
- **Tokens are never logged**; the log carries a hash of `uti` and Entra's request ids.

## Not covered

- **Bearer only.** A stolen grant is worth its remaining seconds (and one use). Proof of possession is an open issue
  in the draft; grants with `cnf` are refused until it is specified.
- **Refusals reveal what is registered.** An unauthenticated caller can learn whether an issuer or tenant is known.
  The draft accepts this so that the right party can act; rate-limit per registration if this matters.
- **Your issuer's DNS and TLS are your trust anchor**, as in every OIDC deployment.
- RS256 access tokens are not issued (ES256 and EdDSA only), although RFC 9068 says RS256 must be supported.

## Reviews

The validator, key fetching and replay cache went through three independent review passes before merge; the token
endpoint, policy, config and every backend were reviewed independently as well. Report vulnerabilities privately
through GitHub's "Report a vulnerability" ([SECURITY.md](https://github.com/cB-Sigma/wag-gateway/blob/main/SECURITY.md)).
