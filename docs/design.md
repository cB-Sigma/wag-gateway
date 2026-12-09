# wag-gateway design

Status: accepted for the first release. The standard it implements is an
individual, exploratory IETF draft
([draft-carleton-workload-authz-grant-02](https://datatracker.ietf.org/doc/html/draft-carleton-workload-authz-grant)),
so this document records where we follow it, where we go further, and where
we deliberately diverge.

## 1. Problem

AI-agent platforms (Claude Managed Agents, Claude Tag, and others following the
draft) mint a short-lived signed JWT per agent, the **Workload Authorization
Grant (WAG)**, and present it to an OAuth authorization server with the RFC 7523
`jwt-bearer` grant. The authorization server trusts the platform's issuer once,
by administrator configuration, and then decides per request what that agent
may get.

Most organizations already run an identity system (Vault/OpenBao, Entra ID,
Keycloak, Ory Hydra, an SSH CA) that cannot accept a WAG directly. wag-gateway
sits in front of it:

```
Agent platform            wag-gateway                         your identity
(issuer of WAGs)    POST /token (jwt-bearer, WAG)
   agent  ───────────────▶ validate ─▶ policy ─▶ backend ─────▶ own JWT | Vault | Entra | Keycloak | Hydra
          ◀─────────────── access token (audience = resource)
```

It must be safe standalone: with no backend configured beyond the default it
issues its own RFC 9068 access tokens. Every integration only ever narrows what
an agent can get, and every error path fails closed.

## 2. Non-goals

- No user login, no authorization code flow. WAG is workload-only. (People
  arrive later with an ID-JAG, or, for people signed in with Entra, an RFC 8693
  token exchange of their Entra access token that may use Entra's on-behalf-of
  flow; see guides/id-jag.md and guides/entra-obo.md. The gateway never signs
  anyone in.)
- No dynamic client registration. Nothing is registered per agent.
- No refresh tokens, ever.
- Not a general-purpose OAuth server. Only the `jwt-bearer` grant carrying a WAG
  (or an ID-JAG) is accepted at the token endpoint, plus token exchange of Entra
  access tokens when `entra_people` is configured.
- The raw WAG is never forwarded to a downstream system.

## 3. Request flow

`POST /token`, `application/x-www-form-urlencoded`, no client authentication:

| parameter    | rule |
|--------------|------|
| `grant_type` | must be `urn:ietf:params:oauth:grant-type:jwt-bearer` |
| `assertion`  | the WAG, compact JWS, at most 16 KiB |
| `resource`   | RFC 8707 absolute URI without fragment; required unless the matched registration sets `default_resource` (Claude Tag profile) |
| `scope`      | optional, space separated |

Repeated parameters are rejected (`invalid_request`). `client_id`, if sent, is
ignored. Client authentication headers are ignored, never required.

Processing order (each step fails closed):

1. Parse the compact JWS. Only algorithms in the allow-list are accepted
   (default `ES256`; `EdDSA`, `ES384`, `RS256`, `PS256` may be enabled per
   issuer). `none` and every HMAC algorithm are rejected at config load and at
   parse time. A `crit` header is rejected.
2. `typ` header must equal `oauth-wag+jwt`, compared per RFC 7515 §4.1.9
   (case-insensitive, `application/` prefix optional). The Claude Tag profile
   may widen this; see §7.
3. Read `iss` from the **unverified** payload only to select candidate
   registrations. `iss` must be an `https` URL with no query or fragment.
4. Match exactly one **issuer registration** (§4). Zero or more than one match is
   `invalid_grant`.
5. Verify the signature only with keys obtained for that registration (inline
   JWKS, `jwks_uri`, or discovery). Keys carried in the token (`jwk`, `jku`,
   `x5u`, `x5c`) are never used. The key's `alg`, if present, must equal the
   header `alg`. Unknown `kid` triggers a rate-limited refetch.
6. Validate claims:
   - `sub`, `jti` non-empty strings with length bounds; `sub` compared
     case-sensitively, never normalized.
   - `aud` equals the gateway issuer (optionally also its token endpoint URL),
     as a string or a one-element array. Arrays with more than one element are
     rejected.
   - `exp`, `iat` required numbers; `nbf` optional. Clock skew default 10 s,
     capped at 30 s. `exp - iat` bounded by the registration's
     `max_assertion_lifetime` (default 60 s; Anthropic issues 45 s).
   - `cnf` present → rejected until proof of possession is specified
     (draft open issue).
   - Tenant claim (when the registration pins one) and `aud_tenant` rules (§4).
7. **Replay**: `(registration, jti)` is recorded single-use until
   `exp + skew` in the replay cache (memory, or Redis for HA). A cache error is
   a refusal (`temporarily_unavailable`), never a pass.
8. **Policy** (§5) chooses resource, scopes, backend and lifetime, or refuses
   with `invalid_target` / `invalid_scope` / `invalid_grant`.
9. **Backend** issues the token. The response always has `access_token`,
   `token_type`, `expires_in`, and `scope` when it differs from the request;
   never `refresh_token`.

Errors follow RFC 6749 §5.2 with `error_description` saying who must act
(draft §7): "administrator of this authorization server" for trust and policy
gaps, "the agent platform" for invalid assertions. Descriptions never echo
untrusted values beyond what is needed and never reveal key material.
`Cache-Control: no-store` on every token response.

## 4. Issuer registrations

Configured once by an administrator; never created by a request.

```yaml
# fragment: add to a complete configuration
issuers:
  - name: acme                                   # stable local id
    issuer: https://identity.anthropic.com/issuers/iss_abc
    keys:
      discovery: true                            # or jwks_uri: / jwks: / jwks_file:
    algorithms: [ES256]
    max_assertion_lifetime: 60s
    tenant: { claim: tenant, value: iss_abc }    # required if issuer is shared
    aud_tenants: [acme-prod]                     # if set, aud_tenant is required and must be listed
```

Rules enforced at load:

- `issuer` is `https`, no query or fragment, no trailing whitespace.
- Registrations that share an `issuer` must all pin a tenant, using the **same
  claim name** and **distinct values**, so an assertion can match at most one.
  A runtime check also refuses if more than one registration matches.
- Discovery fetches `<issuer>/.well-known/openid-configuration`, falling back to
  the RFC 8414 path-inserted `oauth-authorization-server` document, and
  refuses a document whose `issuer` is not byte-identical to the registration.
  `jwks_uri` must be `https`.
- If `aud_tenants` is empty, an assertion carrying `aud_tenant` is refused:
  someone expected routing to a specific account we do not know about.

**Agent identity** is the triple `(registration issuer, pinned tenant value,
sub)`, exposed as `wag.AgentKey`. Nothing keys on `sub` alone. `nickname` is
carried for logs only and never used in a decision or passed downstream.

### Key fetching

- HTTPS only (plain HTTP only with the explicit `insecure_allow_http` dev
  switch, which the server logs loudly).
- 10 s timeout, 1 MiB body limit, no cross-scheme redirects.
- Cached; refreshed every `refresh_interval` (default 15 min). An unknown `kid`
  forces a refetch no more often than `min_refetch_interval` (default 30 s) per
  registration, deduplicated with singleflight.
- If a refresh fails, the previously fetched keys keep working for at most
  `max_stale` (default 1 h); after that the registration refuses everything.

## 5. Policy

Policies are evaluated in file order; the first policy that matches the agent
**and** lists the requested resource wins.

```yaml
# fragment: add to a complete configuration
policies:
  - name: triage-bot
    registration: acme
    match:
      workspace: [wrkspc_01...]        # any of workspace / agent_id / sub / aud_tenant / claims
      agent_id:  [agent_011...]
    resources: [https://mcp.example.com/mcp]
    scopes:
      allowed: [tickets:read, comments:write]
      default: [tickets:read]
      mode: strict                     # strict: any unallowed scope → invalid_scope; subset: grant intersection
    token_ttl: 5m
    backend: default
```

- A policy must narrow below the registration: at least one of `workspace`,
  `agent_id`, `sub`, or a claim matcher, unless it sets
  `all_agents_of_registration: true`, which is logged as a warning at startup.
  A policy for a shared-issuer registration always inherits the tenant pin.
- Requested scopes come from the `scope` parameter; if absent, the policy
  default. If the WAG carries a `scope` claim, requested scopes must also be a
  subset of it (the platform's statement is an upper bound).
- If some policy matches the agent but none lists the resource →
  `invalid_target`. If no policy matches the agent → `invalid_grant`.
- Token lifetime = min(policy `token_ttl`, global `max_token_ttl` (default
  10 min), backend limit). It is never derived from the assertion.

## 6. Backends

```go
type Backend interface {
    Name() string
    Issue(ctx context.Context, req *Request) (*Token, error)
}
```

`Request` carries the validated grant, agent key, policy name, resource,
scopes, TTL and backend parameters from the policy. Each backend lives in its
own package with a fake for tests and maps all downstream failures to
`server_error` / `temporarily_unavailable` without leaking downstream detail to
the caller.

1. **jwt** (default): RFC 9068 access token, `typ: at+jwt`, signed with the
   gateway's ES256 or Ed25519 key; JWKS at `/jwks.json`; `aud` = resource,
   `client_id` = `wag:<registration>`, `sub` = `<registration>:<sub>` by default
   (or the original `sub`), plus a `wag` object with `iss`, `tenant`,
   `agent_id`, `workspace`, `platform`, `aud_tenant`, `policy`. Several keys may
   be published for rotation; one is active.
2. **vault** (Vault or OpenBao):
   - `token` mode: the gateway logs in to Vault and returns a scoped Vault
     token. Either per-agent JWT auth (the gateway signs a 60 s login JWT under
     its own issuer; Vault's JWT auth method trusts the gateway's JWKS; the
     Vault role decides policies) or the gateway's own AppRole/Kubernetes login
     followed by `auth/token/create/<role>` with the policy's Vault policies and
     TTL.
   - `ssh` mode: `POST /ssh/sign` with a gateway-issued access token
     (`Authorization: Bearer`) and `{"public_key": "...", "principals": [...]}`.
     The gateway re-checks the policy recorded in the token, limits principals
     and TTL, calls `<mount>/sign/<role>`, and returns the certificate. This is
     the API cB-Sigma/shellsetu uses.
3. **entra**:
   - B1: the gateway's own app (managed identity, workload identity file, or a
     federated identity credential trusting the gateway's own issuer) runs
     `client_credentials` for `<resource>/.default`. Shared identity; per-agent
     attribution is only in gateway logs.
   - B2 (experimental): per-agent Entra Agent ID. A mapping table
     `(registration, agent_id) → agent identity client id`; the blueprint
     app's credential is exchanged with `fmi_path` for an FMI token, which is
     then the client assertion for the agent identity's `client_credentials`.
     Unmapped agents are refused.
4. **upstream** (Keycloak, Ory Hydra, any RFC 7523 server): the gateway
   re-signs a fresh, short assertion under its own issuer (never the WAG) and
   calls the upstream token endpoint as a confidential client
   (`client_secret_basic`, `client_secret_post` or `private_key_jwt`), or uses
   `client_credentials` for a shared identity.

## 7. Claude Tag compatibility profile

Off by default; enabled per registration with `profile: claude-tag`:

- issuer is the shared `https://identity.anthropic.com/agents`, so a tenant pin
  is mandatory (`tenant` claim, organization id);
- the pin must be the `tenant` claim (other claims such as `platform` are not
  organization-specific), and `sub` must start with
  `wimse://<issuer host>/org/<tenant>/agent/`;
- `max_assertion_lifetime` defaults to 11 min (600 s plus a minute of margin);
- `typ` is undocumented (draft issue #32), so `oauth-wag+jwt`, `JWT` and an
  absent `typ` are accepted;
- Tag sends `resource` only if configured, so `default_resource` is allowed.

## 8. Metadata

- `/.well-known/oauth-authorization-server` (RFC 8414): `issuer`,
  `token_endpoint`, `jwks_uri`, `grant_types_supported:
  [urn:ietf:params:oauth:grant-type:jwt-bearer]`,
  `authorization_grant_profiles_supported: [urn:ietf:params:oauth:grant-profile:wag]`,
  `token_endpoint_auth_methods_supported: [none]`.
- `/.well-known/openid-configuration` mirrors `issuer` and `jwks_uri` so that
  Vault JWT auth and Entra federated credentials can trust the gateway issuer.
- Package `protectedresource` serves RFC 9728 metadata and validates
  gateway-issued access tokens for MCP servers written in Go.

## 9. Replay cache

Interface `replay.Cache { Claim(ctx, key, until) (fresh bool, err error) }`.

- `memory`: map with a periodic expiry sweep and a hard entry cap; a full
  cache refuses (fail closed).
- `redis`: `SET key 1 NX PX <ttl>` with the TTL computed on the gateway's
  clock and client retries disabled; any error refuses. Keys are `wag:jti:`
  + SHA-256 of the length-prefixed (issuer, pinned tenant, jti).
- The validator refuses to start without a replay cache unless a library
  caller explicitly sets `DisableReplay` (decoders, test harnesses).
- The jti is consumed only after policy has approved the request, so a
  refused request does not burn it (`Check` → policy → `Consume`).

A single gateway instance may use memory; more than one instance must share
Redis (the server warns when it cannot tell).

## 10. Packages

```
wag/                 importable validator: Registration, Validator, Grant, AgentKey, errors
wag/keys             key sources (static, jwks_uri, discovery) with caching
replay/              Cache interface, memory, redis
policy/              policy evaluation
backend/             Backend interface, Request, Token
backend/jwt          RFC 9068 issuer + signing keys
backend/vault        Vault / OpenBao (token, ssh)
backend/entra        Entra B1 / B2
backend/upstream     Keycloak / Hydra / generic RFC 7523
server/              HTTP handlers (/token, metadata, /jwks.json, /ssh/sign, health)
config/              YAML + env loading and validation
protectedresource/   RFC 9728 helper + access token verifier
mockissuer/          test WAG issuer (library and cmd)
conformance/         black-box suite runnable against any AS URL
cmd/wag-gateway, cmd/wag-mock-issuer, cmd/wag-conformance
```

## 11. Security posture summary

- Fail closed everywhere: unknown issuer, ambiguous match, stale keys, replay
  cache error, policy gap, backend error.
- No per-agent state is required to accept a new agent; the only state is the
  replay cache. A per-registration rate limit on new tokens bounds abuse.
- Secrets in config come from files (`*_file`) or environment variables; they
  are never logged. Logs carry registration, `sub`, `jti` hash, decision and
  reason.
- Bounded inputs: form body 64 KiB, assertion 16 KiB, claim strings 1 KiB,
  JWKS 1 MiB.

## 11a. External policy decision points (AuthZEN, OPA)

Verified against primary sources on 2026-12-09:

- **AuthZEN Authorization API 1.0 is a Final Specification**, published on 11 January 2026
  (<https://openid.net/specs/authorization-api-1_0.html>). The OpenID Foundation vote announcement was made on
  12 January 2026 (81 approve, 1 object, 25 abstain). Draft 01 was the Implementer's Draft (November 2024); drafts 02
  to 05 added batch evaluations and search. Profiles for OAuth token issuance, obligations, MCP and access requests
  are working-group drafts (<https://openid.net/wg/authzen/specifications/>).
- **Access Evaluation:** `POST /access/v1/evaluation`.
    - The request has `subject` {type, id, properties?}, `action` {name, properties?}, `resource` {type, id,
      properties?} and an optional `context`.
    - The response is `{"decision": bool, "context"?}`, and a deny is HTTP 200 with `decision: false`.
    - Errors are 400/401/403/500 with a plain string body.
    - Receivers must ignore unknown fields.
    - `X-Request-ID` is recommended, and the PDP must echo it.
    - Discovery is optional, at `/.well-known/authzen-configuration` (`policy_decision_point`,
      `access_evaluation_endpoint`, ...). wag-gateway does not use it: the URL is configured.
- **Response context is implementation-defined** (§5.5.2), and the spec has no standard field for narrowing scopes.
  The draft "AuthZEN Profile for OAuth 2.0 Token Issuance" narrows with one batch evaluation per scope
  (`execute_all`). wag-gateway therefore takes the decision as yes/no only, and may adopt the profile once it is final.
- **PEP to PDP authentication** is out of scope of the spec (§2, §11.2: mTLS, OAuth or an API key are suggested).
  wag-gateway supports a bearer token and mTLS.
- **Interop** (<https://authzen-interop.net>, results in github.com/openid/authzen). Every draft-02 test passed for
  the implementations shown:
    - Aserto/Topaz, Axiomatics, Cerbos, Hexa, PlainID, SGNL and Rock Solid Knowledge (Enforcer);
    - Amazon Verified Permissions (Cedar), Ping Authorize, OpenFGA and WSO2;
    - EmpowerID, Indykite, Permit.io and Apache KIE;
    - OPA, through an interop proxy.

  These are interop runs, not certification; AuthZEN certification is "being developed".
- **OPA's data API** (`POST /v1/data/<path>` with `{"input": ...}`) returns `{"result": ...}`. An undefined rule gives
  HTTP 200 with no `result`, which wag-gateway treats as a refusal. OPA has no native AuthZEN endpoint, so the gateway
  speaks both.

Design: the gateway's own policy first, then the PDP; both must allow, so the PDP only narrows. Every failure refuses,
and refusals happen before the grant's `jti` is consumed. Only "yes" decisions are cached, for at most a minute and
only if configured. Redirects are never followed, responses are capped at 64 KiB, and the timeout is at most 10 s.

## 12. Decisions log

- Check order and reason codes are shared with cB-Sigma/oauth-wag's
  language-neutral test vectors: malformed → typ → alg → crit → iss →
  registration (issuer_unknown, tenant_unknown, issuer_ambiguous) →
  per-issuer alg → key → signature → claim presence/types → cnf → aud → time
  → aud_tenant → policy (agent, resource, scope) → replay.
- Header parameters `jku`, `jwk`, `x5u`, `x5c` and `b64` are refused
  outright, not just ignored. Assertions must be strict base64url.
- `error_description` never echoes untrusted values and uses only RFC 6749
  §5.2 characters.
- Key-fetch and replay-cache failures return `temporarily_unavailable`
  (HTTP 503 with Retry-After) rather than `invalid_grant`: they are not the
  platform's fault and a retry may succeed.
- Gateway instances sharing Redis must keep NTP-synced clocks: replay
  TTLs are computed from each instance's clock.
- `http://` issuers are accepted only with the explicit `insecure_dev`
  switch (`InsecureAllowHTTPIssuers` in the library), for local runs.
- Error reasons do reveal to an unauthenticated caller whether an issuer or
  tenant is registered. The draft (§7, §10) accepts this so that the right
  party can act; the gateway rate-limits per registration.

- Policy matchers that are present but empty (`workspace:`, `[]`, `[""]`,
  or a `${VAR}` that expands to nothing) are configuration errors: they
  would otherwise silently widen a rule. Environment values may not be empty
  or contain line breaks.
- Without a `scope` parameter the rule's default scopes apply; the grant's
  `scope` claim only bounds what may be granted. Empty `scope=` and
  `resource=` count as absent (RFC 6749 §3.1).
- Claim matchers accept string claims and arrays of strings (e.g. `roles`).
- For an issuer with a path (`https://host/oauth2`), every endpoint lives
  under that path and metadata is served at the RFC 8414 and both OIDC
  discovery locations. A stub `authorization_endpoint` answering
  `unsupported_response_type` is advertised because some MCP client SDKs
  require the field.
- Every 503 carries `Retry-After`. Responses omit `issued_token_type`.
- Issued tokens use ES256 or EdDSA. RFC 9068 §2.1 says RS256 MUST be
  supported; we deliberately do not issue RS256 yet. If a resource server
  only accepts RS256, open an issue.
- Registration names are `[A-Za-z0-9._-]{1,64}` and may not be `wag`, so
  `sub` (`<registration>:<sub>`) and `client_id` (`wag:<registration>`)
  cannot collide across registrations.

- Vault: after every login or token creation the gateway calls
  `lookup-self` and revokes and refuses a token that never expires,
  outlives the policy TTL (5 s slack), is periodic, or is renewable without
  an explicit max TTL within the policy. Login audiences are plain names
  (no `:`), reserved against policy resources, and the gateway's own login
  uses a separate audience.
- `/ssh/sign` accepts only access tokens issued for the policy's dedicated
  `params.ssh_resource`, so a resource server that receives an agent's
  token cannot mint certificates. Certificates never outlive the access
  token; the CA's certificate is parsed and checked before it is returned.
- Downstream-decided lifetimes (Entra; upstreams with
  `accept_downstream_lifetime`) are passed through up to
  `max_downstream_token_ttl` (2 h); every other backend must stay within the
  policy TTL. Backends reserve the audiences of their own credentials
  (`api://AzureADTokenExchange`, upstream assertion audiences, Vault login
  audiences) and no jwt-backend policy may issue tokens for them.
- The `inspect` package (decode + lint, no verification) backs both
  `wag decode` and the in-browser decoder; the browser decoder verifies
  only against a JWK Set the page holds and never sends the token.

- The validator follows revision 2 of the oauth-wag contract and runs all
  of its language-neutral vectors (internal/vectors): I-JSON parsing;
  `typ` JWT or absent decided after the issuer match (Claude Tag only);
  NumericDates compared as doubles; `aud` arrays longer than one are
  `aud_mismatch`; unusable JWKs skipped; an unknown `kid` whose refetch
  fails is `keys_unavailable`; key fetches never follow redirects; without
  a `scope` parameter the grant's scopes allowed by policy are granted;
  replay keys are the shared netstring form
  (`oauth-wag:jti:<sha256>`), so Go, Python, TypeScript and Rust
  processes can share one Redis; clock skew up to 60 s.
- Policy `params` and upstream scope enforcement are follow-ups from the
  final pre-release review (low severity).

- Cloud federation (owner request before v0.1.0). The gateway is an OIDC
  issuer that downstream systems trust once; every per-agent JWT it signs
  has `sub` = `<registration>:<agent sub>` and one audience per system.
  - `aws`: STS AssumeRoleWithWebIdentity (unsigned; no AWS keys stored).
    The web identity token carries AWS's role and session_duration claims,
    so it is bound to the policy's role and TTL even when handed to the
    agent (`output: web_identity_token`). These are AWS's documented
    https://aws.amazon.com/roles, session_duration and role_session_name
    claims (AssumeRoleWithWebIdentity API reference), verified against the
    page after two re-reviewers doubted them. Session policies are refused in
    that mode because the agent could omit them. RoleSessionName always
    includes a hash of the full subject (no collisions on truncation).
    Session tag values are never rewritten; unrepresentable values refuse.
    Credentials come back as `aws_credentials` in credential_process form,
    `token_type` `N_A`.
  - `gcp`: STS token exchange then generateAccessToken (lifetime = TTL).
    Returning the federated token is a separate, explicit backend mode
    (`return_federated_token`) that cannot impersonate, because the token
    acts as the agent's principal everywhere; the JWT's expiry bounds it.
  - Kubernetes needs no backend: the jwt backend's tokens are accepted by
    the API server's structured authentication configuration.
  - Two independent security reviews (both: no critical; findings fixed:
    web identity token binding, federated-token mode opt-in, session name
    collisions, tag rewriting, clock-skew clamp, cross-type audience
    collisions refused at config time, strict params, error mapping). Two
    re-reviews then found: GCP impersonation must exchange for
    cloud-platform; federated-token and impersonating backends must not
    share a pool (refused); google_subject_claim with a wag_subject_hash
    claim; STS/IAM error mapping by code; endpoint overrides limited to
    AWS/Google hosts without insecure_dev. All fixed.
  - ES256 is required by AWS, Google and Kubernetes (no EdDSA); the aws and
    gcp backends refuse an EdDSA key.
  - Out of scope, per the draft: acting on behalf of a principal and
    chaining (see pcarleton/draft-carleton-workload-authz-grant#30).

## 13. Open questions tracked against the draft

- `aud` as one-element array (Anthropic) vs single value (draft): we accept
  both, reject longer arrays.
- Mandatory replay protection (draft open issue): we enforce it.
- Proof of possession (`cnf`): rejected until specified.
- Claude Tag `typ`: compatibility profile only.
