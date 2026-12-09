# People signed in with Entra (on-behalf-of)

Some clients already have a person signed in with **Microsoft Entra ID** and hold that person's Entra access token.
wag-gateway can act for such a person without an ID-JAG: the client exchanges the person's Entra access token at the
gateway's token endpoint (RFC 8693 token exchange), authenticating as itself at the same time. The gateway checks the
token, links the person to a local user, applies your policies for people, and then either:

- obtains a token for a downstream Microsoft API (Microsoft Graph, or your own API) with Entra's **on-behalf-of**
  (OBO) flow, for one scope you configure per target; or
- issues a token from any other backend for people (the gateway's own JWT, Vault / OpenBao, SSH certificates, AWS,
  Google Cloud, Keycloak or Ory Hydra with `grant: jwt_bearer`), exactly as for a person who arrived with an ID-JAG.
  No OBO call happens then.

!!! warning "Verified against a fake Entra only"
    This feature follows Microsoft's published documentation (the
    [OBO flow](https://learn.microsoft.com/entra/identity-platform/v2-oauth2-on-behalf-of-flow),
    [access token claims](https://learn.microsoft.com/entra/identity-platform/access-token-claims-reference),
    [token validation](https://learn.microsoft.com/entra/identity-platform/access-tokens) and
    [claims challenges](https://learn.microsoft.com/entra/identity-platform/claims-challenge)). Its tests run against
    a fake Entra (OpenID Connect metadata, JWK Set and a token endpoint) written from that documentation. It has
    **not** been run against a real Entra tenant. See [What is not verified](#what-is-not-verified).

## The request

```
POST /token
Authorization: Basic <client_id:client_secret>                  (or private_key_jwt)
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:token-exchange
&subject_token=<the person's Entra access token for the gateway's app>
&subject_token_type=urn:ietf:params:oauth:token-type:access_token
&resource=https://graph.microsoft.com                           (or audience=...; one target)
```

A successful answer is an RFC 8693 response with `issued_token_type`, never a refresh token:

```json
{"access_token":"eyJ0eXAi...","token_type":"Bearer","expires_in":3599,
 "scope":"https://graph.microsoft.com/User.Read",
 "issued_token_type":"urn:ietf:params:oauth:token-type:access_token"}
```

The gateway runs these checks in order. Each refusal is final; nothing is retried.

1. **The client authenticates** with `client_secret_basic` or `private_key_jwt` (the [`clients`](id-jag.md#configuration)
   of ID-JAG). The Entra token alone is never enough: without client authentication the answer is `invalid_client`
   (401) before the token is read. Clients by metadata document (CIMD) can't be used here. Each authenticated client
   is then rate-limited (`entra_client_rate_limit`, default 50/s and burst 100, each defaulted on its own) **before**
   the token is verified, so a client can't make the gateway verify signatures or fetch keys without bound. This limit
   can't be disabled; raise it for a client that serves many people.
2. **The request is shaped right.** `subject_token_type` must be the access token type; the ID token type is refused,
   as are `actor_token`, `actor_token_type`, DPoP and any `requested_token_type` other than an access token. The
   target is `resource` or `audience` (if both are sent they must be equal) and must be a resource of a policy for
   people.
3. **The Entra token is verified** (see [Validation](#validation)).
4. **The calling Entra application is bound to the client.** The token's `azp` (the application the person signed in
   to) must be mapped to exactly the client that just authenticated. A client cannot present tokens that another
   application obtained. The token's `azpacr` (how that application authenticated to Entra: `0` public client, `1`
   client secret, `2` certificate or assertion) must be at least the binding's `min_azpacr` (default `1`: tokens a
   public client obtained are refused unless the binding says `min_azpacr: 0`).
5. **Rate limits**: first the entry's own `rate_limit` per person and client, then the gateway's top-level
   `rate_limit` applied per `entra_people` entry. The tenant-wide budget is spent only by requests the per-person
   limit let through, so one throttled person can't use it up for everyone.
6. **The person must be linked** to a local user in `users`, by `oid` (or by email, only if you opted in).
7. **A policy for people** must allow that user, with that client, to reach the target; then the
   [external policy](../external-policy.md), if the policy names one.
8. **The backend issues the token.** For OBO, the gateway calls Entra with the person's token.

Every refusal of the kind "this person may not" (an unbound client, an unlinked person, no policy, an external
policy's deny) is the same `access_denied` with the same description, as for ID-JAG. The reason is in the log.

## Validation

The token must be a **delegated v2.0 access token issued by a configured tenant for the gateway's own Entra
application**:

| Check | Rule |
| --- | --- |
| Signature | RS256 with a key of the tenant (with `use` absent or `sig`), chosen by `kid`, from the tenant's v2.0 OpenID Connect metadata (`<authority>/<tenant>/v2.0/.well-known/openid-configuration`) or a key source you configure. Nothing in the token header (`jku`, `jwk`, `x5u`, `x5c`) is used; encrypted tokens are refused. |
| `iss` | exactly `<authority>/<tenant id>/v2.0` of a configured entry |
| `tid` | that tenant id, and the tenant id in `iss` |
| `aud` | the gateway's application (client) id `app_id`. Microsoft documents that v2.0 tokens always carry the API's client id here, so an application ID URI (`api://...`) is refused |
| `ver` | `2.0`. v1.0 tokens (issuer `https://sts.windows.net/<tenant>/`) are refused: set `requestedAccessTokenVersion` to `2` in the gateway application's manifest |
| `exp`, `nbf`, `iat` | within the gateway's `clock_skew`; `iat` is required, and `exp - iat` may not exceed 24 hours |
| A person, not an app | `scp` must be a non-empty scope string (with `scopes` set, it must contain one of them); a token with `roles` and no `scp`, or `idtyp` other than `user`, is an app-only token and is refused; `oid` must be a GUID different from `sub` |
| Not an ID token | `nonce`, `at_hash` and `c_hash` are refused; `azp` must be a GUID different from `aud` (an ID token's `aud` is the client itself) |
| Members only | `acct` must be `0` (a member of the tenant). Guests (`acct` `1`) and tokens without `acct` are refused unless `allow_guests: true`; `acct` is an optional claim the gateway's application must request |
| `azp`, `azpacr` | `azp` mapped to the authenticated client in the entry's `clients`; `azpacr` at least the binding's `min_azpacr` |

The person is `(tid, oid)`. `oid` is immutable and the same for the person across applications in a tenant; it is
what you link in `users`. `email`, `preferred_username` and `upn` are never used, unless you set `trust_email` (see
below).

**Replay.** Entra access tokens are reusable bearer tokens that live 60 to 90 minutes; a client may legitimately
present the same one many times. The gateway does not treat `uti` (Entra's token id) as single-use: doing so would
break ordinary clients and protect nothing a stolen token's holder can't do with Entra directly. Instead requests are
rate-limited per client and per person and client, and OBO results are cached per presented token (see
[Cache](#cache)). The log records a hash of `uti` for correlation.

## Configuration

`entra_people` is its own section, apart from `identity_providers` (which trusts ID-JAGs): an Entra tenant here
proves who a person is with its own access tokens, not with a grant. Each entry is still an *identity provider* for
users' links and for policies for people, so the same policy machinery applies.

```yaml
issuer: https://wag.example.com
signing:
  key_file: /run/secrets/wag-signing.pem

entra_people:
  - name: contoso                                    # the identity provider name in links and policies
    tenant_id: 11111111-2222-3333-4444-555555555555  # your tenant (never common, organizations or consumers)
    app_id: aaaaaaaa-0000-0000-0000-000000000001     # the gateway's Entra application (client) id = aud
    # authority: https://login.microsoftonline.com   # default; sovereign clouds use their own
    # keys: {discovery: true}                         # default: the tenant's v2.0 OpenID Connect metadata
    scopes: [access_as_user]                         # optional: the delegated scope the gateway's app exposes
    clients:                                         # each calling Entra application -> the one client that may present its tokens
      - azp: bbbbbbbb-0000-0000-0000-000000000002
        client_id: desk-agent
        # min_azpacr: 1                              # default; 0 also accepts tokens public clients obtained
    trust_email: false                               # default; see below
    allow_guests: false                              # default: members (acct 0) only
    rate_limit: {per_second: 1, burst: 10}           # per person and client (default)

clients:
  - client_id: desk-agent
    auth_method: private_key_jwt
    keys:
      jwks_uri: https://desk-agent.example.com/jwks.json

users:
  - name: alice
    links:
      - identity_provider: contoso
        subject: 0a0a0a0a-0000-0000-0000-00000000a11c   # the person's oid

backends:
  - name: default
    type: jwt
  - name: graph-obo
    type: entra
    config:
      mode: on_behalf_of
      tenant_id: 11111111-2222-3333-4444-555555555555  # the entry's tenant
      client_id: aaaaaaaa-0000-0000-0000-000000000001  # the entry's app_id
      credential:
        source: self                                   # or managed_identity / file; no client secret
      # obo_cache_size: 10000                          # -1 disables the cache
      # app_id_uris: [https://gateway.contoso.example] # the app's custom identifier URIs, refused in entra_scope

policies:
  - name: people-graph
    identity_provider: contoso
    match:
      users: [alice]                                   # or all_users: true
      clients: [desk-agent]                            # optional
    resources: [https://graph.microsoft.com]           # the target clients name (a label: see below)
    backend: graph-obo
    params:
      entra_scope: https://graph.microsoft.com/User.Read   # fixed; the client cannot choose it

  - name: people-docs                                  # the same person, any other backend for people
    identity_provider: contoso
    match: {users: [alice]}
    resources: [https://docs.example.com/mcp]
    scopes: {allowed: [docs:read], default: [docs:read]}
    backend: default                                   # the gateway's own JWT

entra_client_rate_limit: {per_second: 50, burst: 100}  # per client, before verification (default)
```

Configuration rules:

- **Names** of `entra_people` entries are unique across `issuers` and `identity_providers`. A tenant's issuer may not
  also be an issuer or an ID-JAG identity provider.
- **Clients** in `entra_people.clients` must be registered `clients`. Each `azp` is a GUID, listed once, and never the
  gateway's own `app_id`. Several `azp`s may map to one client.
- **The OBO backend belongs to one entry.** A policy that uses an `entra` backend in `on_behalf_of` mode must name an
  `entra_people` entry whose tenant, authority and `app_id` are the backend's `tenant_id`, `authority` and
  `client_id`. No policy for agents may use it, and no ID-JAG policy either.
- **`params.entra_scope` is required** on every policy for people on the OBO backend: one or more delegated scopes of
  one downstream API, separated by single spaces. `offline_access`, `openid`, `profile` and `email` are refused (the
  gateway never asks for a refresh token), and so is a scope of the gateway's own application: `<client_id>/...`,
  `api://<client_id>/...`, and any custom identifier URI you list in the backend's `app_id_uris` (list them all: the
  gateway can't read the application's `identifierUris`). Even without that list, a token Entra issued back to the
  gateway's own application would be refused if presented, because its `azp` would equal its `aud`. The client's `scope`
  parameter can't change what is asked of Entra; leave it out (a policy without `scopes` refuses it with
  `access_denied`).
- **The target is a label.** `resource` (or `audience`) only selects the policy. The token Entra returns is for
  `params.entra_scope`, whatever the policy's `resources` say: one `entra_scope` serves every resource the policy
  lists. Give each downstream API its own policy, with its resource named after it.
- **Email** (`trust_email: true`, off by default): a user may then be linked by `email`, but only for tokens of
  members whose `email` claim comes with `xms_edov: true` (Microsoft: the email's domain owner is verified). Guests are
  never linked by email, even with `allow_guests`. Microsoft warns that `email` is mutable and must not be used for
  authorization: tenant administrators (and, depending on the tenant, users) can change a user's mail attribute, so an
  email link is only as good as `xms_edov` and your tenant's control over mail; prefer `oid`. You must add the
  optional claims `email` and `xms_edov` to the gateway application's access tokens for this to work at all, and set
  `pseudonym_key_file` (see the [configuration reference](../reference/configuration.md)).
- **Guests** (`allow_guests: true`, off by default): guest users of the tenant (`acct` `1`) are accepted and linked
  by their `oid` in this tenant. A token without `acct` is then treated as a guest. Request the optional claim `acct`
  for the gateway's application: without it, every token is refused while `allow_guests` is off.
- **Lifetime.** A token whose `exp - iat` exceeds 24 hours (plus `clock_skew`) is refused. Ordinary Entra access
  tokens live 60 to 90 minutes. With continuous access evaluation (CAE), a client declares that it handles claims
  challenges by sending `xms_cc` (`cp1`) in its claims request; whether Entra then issues a long-lived token (20 to
  28 hours) depends on the resource supporting CAE. The gateway does not take part in CAE for its own tokens: it
  ignores `xms_cc`, sends no claims challenges for them, and can't learn of a revoked session before the token's
  `exp`. So a token for the gateway's application that lives longer than 24 hours is refused whatever the client
  declared, and a shorter one is accepted whether or not it carries `xms_cc`.
- Lists and keys that are present but empty are errors, as elsewhere.

## The Entra side

### The gateway's application

Register one application for the gateway in your tenant (single tenant). It is both the API that clients get tokens
for and the confidential client that performs OBO.

1. **Expose an API.** Set an application ID URI (`api://<app id>` is recommended) and add a delegated scope such as
   `access_as_user`. List it in `scopes` above.
2. **v2.0 access tokens.** In the manifest, set `api.requestedAccessTokenVersion` to `2`. Without it Entra issues
   v1.0 tokens for the gateway, which the gateway refuses.
3. **Optional claims** (Token configuration, access token): add `acct`, which the gateway needs to tell members from
   guests (without it every token is refused unless `allow_guests`). Add `email` and `xms_edov` only if you use
   `trust_email`.
4. **API permissions** (`requiredResourceAccess`): add the delegated permissions the OBO targets need, for example
   Microsoft Graph `User.Read`. Only delegated permissions matter for OBO; app roles are never passed on.
5. **Credentials: no client secret.** Add a federated identity credential that trusts the gateway's own issuer
   (`credential.source: self`: issuer = the gateway's issuer, subject = `urn:wag-gateway:backend:<backend name>`,
   audience `api://AzureADTokenExchange`; Entra must reach the gateway's `/.well-known/openid-configuration`), or use
   `managed_identity` or `file` as for the [Entra backend](../backends/entra.md). Certificate credentials are not
   implemented.
6. **No custom signing key.** Microsoft states that applications with custom signing keys (claims mapping, SSO
   enterprise apps) cannot be middle tiers in OBO.

### Consent

The person never sees the gateway, so consent for the downstream permissions has to exist before the first request;
otherwise Entra answers the OBO request with an error such as `AADSTS65001` and the gateway refuses with
`invalid_grant`. Microsoft describes three ways:

- **Admin consent.** A tenant administrator grants the gateway application's required permissions for everyone. This
  is the simplest and the most predictable for a gateway.
- **`knownClientApplications`** (in the gateway application's manifest, `api.knownClientApplications`): list the
  client applications' app ids. When a person consents to the client with the `.default` scope of the gateway
  (`scope=openid api://<gateway app id>/.default`), the consent covers both the client and the gateway's own
  downstream permissions. Microsoft requires the client and the gateway application to be registered in the same
  tenant, and warns not to combine `.default` with other delegated scopes in one request.
- **`preAuthorizedApplications`** (`api.preAuthorizedApplications`): pre-authorize a client application for the
  gateway's delegated scope (`access_as_user`), so people are not asked to consent to the client calling the gateway.
  It does not grant the gateway's own downstream permissions; combine it with admin consent.

### Clients

A client gets the person's token for the gateway with any interactive flow (authorization code with PKCE, for
example), asking for `api://<gateway app id>/access_as_user`. Map the client's Entra application id (the token's
`azp`) to its gateway `client_id` in `entra_people.clients`.

## On-behalf-of

The OBO backend sends, once and without retries:

```
POST <authority>/<tenant>/oauth2/v2.0/token
grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer
&client_id=<app_id>
&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer
&client_assertion=<the gateway's own assertion>
&assertion=<the person's access token>
&scope=<params.entra_scope>
&requested_token_use=on_behalf_of
```

with a fresh `client-request-id` header (and `return-client-request-id: true`), so the request can be found in
Entra's sign-in logs. The gateway returns Entra's access token, its `expires_in` (Entra decides the lifetime,
usually 60 to 90 minutes; the gateway can't shorten it and caps it with `max_downstream_token_ttl`) and the scope
Entra granted. A refresh token is never requested; if Entra sent one anyway it is dropped. The policy's `token_ttl`
does not apply to these tokens (a warning is logged, as for the Entra backend's other modes).

!!! danger "It is a bearer token, and Microsoft discourages relaying it"
    The token returned is a bearer token for the downstream API: whoever holds it can use it until it expires, and
    it can't be revoked per request. Microsoft's OBO documentation says **not** to send tokens issued to a middle
    tier anywhere but their audience, because relaying them to a client raises the risk of interception, defeats
    token binding and step-up Conditional Access, and is incompatible with device-based policies. Returning the
    token to the client is exactly that relay. Use this mode only for clients you trust as much as the gateway
    (your own agents, on your network), give the downstream scopes the least privilege that works, and keep
    `entra_scope` narrow. A proxy mode, in which the gateway calls the downstream API itself and the token never
    leaves it, is on the [roadmap](#roadmap).

### Cache

OBO results are cached in memory, keyed by tenant, `oid`, client, calling application (`azp`), policy, target, scope
**and the SHA-256 of the person's token**, as MSAL does for OBO. Only the very same Entra token presented again is
served from the cache. A new token of the same person (after an MFA step-up or without one, from another device or
session, through another application bound to the same client) is always exchanged again, so Entra evaluates
Conditional Access for that token; a downstream token obtained with one sign-in is never handed out for another. An
entry is used until two minutes before the earlier of the downstream token's expiry and the presenting token's own
expiry. The cache is bounded (`obo_cache_size`, default 10 000 entries; `-1` disables it) and local to each gateway
instance.

### Conditional Access (claims challenges)

If Entra answers the OBO request with `interaction_required` or `invalid_grant` **and a `claims` member** (for
example `AADSTS50076`, `50079` or `50158`: MFA, enrolment, an external security check), the person has to sign in
again. The gateway drops every cached token of that person and answers the client, without retrying:

```
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer error="insufficient_claims", claims="eyJhY2Nlc3NfdG9rZW4iOnsi...",
                  authorization_uri="https://login.microsoftonline.com/<tenant>/oauth2/v2.0/authorize"
Content-Type: application/json

{"error":"insufficient_claims","error_description":"Entra requires the person to satisfy a Conditional Access policy; ..."}
```

`claims` is the claims request from Entra, base64-encoded as Microsoft's claims challenge format specifies. The client
decodes it, signs the person in again with it as the `claims` parameter of its authorization request, and exchanges
the new token. Other Entra refusals become `invalid_grant` ("the downstream identity system refused this request"),
and Entra being unavailable becomes `temporarily_unavailable`; the Entra error codes, `trace_id` and `correlation_id`
are in the gateway's log.

**Continuous access evaluation.** In its own on-behalf-of requests, the gateway does not declare the `cp1` client
capability (`xms_cc`). Declaring it promises that every client of the gateway handles claims challenges from the
downstream API, and lets Entra issue long-lived (up to 28 hours) CAE tokens for downstream resources that support
CAE, whose revocation relies on the resource sending challenges at use time. The gateway hands tokens to
clients and can't make that promise for them, so it keeps ordinary short tokens. This may change with the proxy mode.

## What the tokens say

With the gateway's own JWT backend, an Entra person's token is the same as an ID-JAG person's (see
[People: ID-JAG](id-jag.md#what-the-token-says)): `sub` is the local user, `act.sub` the client, and the `idjag`
object records `identity_provider` (the `entra_people` name), `iss` (the Entra tenant's issuer), `sub` (the `oid`) and
`tenant` (the `tid`). Vault, SSH, AWS, Google Cloud, Keycloak and Hydra receive the same person as for ID-JAG.

## Logs

```json
{"msg":"token issued","profile":"entra-obo","client":"desk-agent","identity_provider":"contoso",
 "entra_tid":"11111111-...","entra_oid":"0a0a0a0a-...","entra_azp":"bbbbbbbb-...","uti_sha256":"...","user":"alice",
 "policy":"people-graph","backend":"graph-obo","downstream_request_id":"<client-request-id> <x-ms-request-id>",
 "audit":"person alice via client desk-agent","target":"https://graph.microsoft.com",
 "scope":"https://graph.microsoft.com/User.Read","expires_in":3599}
```

Neither the person's token nor the downstream token is ever logged. A token served from the cache shows
`downstream_request_id` with a `cached:` prefix.

## Metadata

With `entra_people` configured, `grant_types_supported` lists `urn:ietf:params:oauth:grant-type:token-exchange`.
Without it, token exchange is neither advertised nor accepted (`unsupported_grant_type`).

## What is not verified

Everything above was tested against a fake Entra built from Microsoft's documentation, not a real tenant. In
particular, these are assumptions taken from the documentation:

- the exact error bodies of the OBO endpoint (that a step-up comes as `interaction_required` or `invalid_grant` with
  a `claims` string, and the `error_codes`, `trace_id` and `correlation_id` members);
- that `client-request-id` is echoed and recorded, and that `x-ms-request-id` is sent;
- the shape of real tokens (v2.0 claims, `idtyp`, `xms_edov` as a JSON boolean, guests' `tid` and `oid`), the
  tenant's metadata and key set, and key rotation;
- the type of `acct` in real tokens (the gateway accepts the number or the string `0` or `1`) and that Entra emits it
  for the gateway's application once requested;
- that a federated identity credential with the gateway's own issuer works for OBO as it does for client credentials
  (Microsoft documents client assertions for OBO with a certificate; the gateway sends its own signed assertion);
- the consent behaviour of `knownClientApplications` and `preAuthorizedApplications`.

If you run it against a real tenant, please report what you find.

## Roadmap

- **Proxy mode.** The gateway calls the downstream API on the person's behalf and returns only the API's answer, so
  the OBO token never leaves the gateway, as Microsoft recommends. That would also make declaring `cp1` (CAE)
  possible.
- Certificate credentials for the gateway's application.
- Tenant-independent validation (`common` or `organizations` metadata) is not supported: each entry trusts one
  tenant. For a multi-tenant gateway application, configure one entry (and one OBO backend) per tenant.
