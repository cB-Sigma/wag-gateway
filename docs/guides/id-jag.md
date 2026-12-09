# People: ID-JAG

A Workload Authorization Grant (WAG) says *"this agent, as itself"*. An **Identity Assertion JWT Authorization
Grant** (ID-JAG) says *"this client may act for this person"*. Your enterprise identity provider issues it to a
client after the person signs in with single sign-on. The client then presents it at the gateway's token endpoint
together with its own client credentials. MCP calls this
[Enterprise-Managed Authorization](https://modelcontextprotocol.io/).

This page is the reference for how the gateway handles ID-JAGs. For a step-by-step set-up with a complete
configuration and a test, see [ID-JAG with Okta, Entra or Keycloak](idjag-okta.md).

wag-gateway accepts both kinds of grant at the same token endpoint. The grant's `typ` header alone decides how it
is handled:

| `typ` | Grant | Who it names |
| --- | --- | --- |
| `oauth-wag+jwt` (and `JWT` or absent for Claude Tag) | WAG | an agent |
| `oauth-id-jag+jwt` | ID-JAG | a person, and the client acting for them |

!!! note "Status"
    ID-JAG is specified in draft-ietf-oauth-identity-assertion-authz-grant-06, an OAuth working group Internet-Draft
    and not yet an RFC. wag-gateway verifies ID-JAGs with the Go `idjag` package of
    [oauth-wag](https://github.com/cB-Sigma/oauth-wag), its reference implementation of the shared behavioural
    contract, and runs that project's test vectors (`spec/vectors/idjag.json`) in its own tests.
    Identity provider issuers and key URLs must be `https://` URLs; with `insecure_dev`, `http://` is also
    accepted on `localhost`, `127.0.0.1` or `[::1]` (and nowhere else), for mock identity providers.

!!! tip "People signed in with Microsoft Entra ID"
    A client that already holds a person's Entra access token doesn't need an ID-JAG: it can exchange that token at
    the same endpoint. The same `clients`, `users`, policies for people and external policy apply. See
    [People signed in with Entra (on-behalf-of)](entra-obo.md).

## The request

```
POST /token
Authorization: Basic <client_id:client_secret>          (or private_key_jwt)
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer
&assertion=<ID-JAG>
&resource=https://docs.example.com/mcp                  (optional)
&scope=docs:read                                        (optional)
```

The gateway runs these checks in order:

1. **The client authenticates.** It uses either `client_secret_basic` or `private_key_jwt`, never both.
   `client_secret_post` is refused. A request without client authentication gets `invalid_client` before the
   gateway reads the grant. `actor_token` and DPoP are refused.
2. **The grant is verified** against the identity provider's keys:
    - its `typ` must be exactly `oauth-id-jag+jwt`;
    - its `aud` must be this gateway's issuer and nothing else;
    - it must be short-lived;
    - its `client_id` must be the client that just authenticated;
    - the identity provider's own policy (clients, subjects, claims, scopes) must allow it.
3. **The person must be linked** to a local user in the `users` table. Nobody is linked by default.
4. **A policy for people** must allow that user, with that client, to reach the resource.
5. **The grant's `jti` is spent.** Only now is the grant used up, so a refused request never consumes it.
6. **The backend issues the token.**

## Configuration

Identity providers are kept apart from `issuers`. `issuers` hand WAGs to agents; `identity_providers` vouch for
people.

```yaml
# fragment: the ID-JAG sections; see the guide below for a complete configuration
identity_providers:
  - name: corp
    issuer: https://acme.okta.com
    keys:
      discovery: true             # or jwks_uri / jwks_file / jwks
    algorithms: [RS256, ES256]    # default
    # multi_tenant: true          # for an issuer shared by many tenants...
    # tenant: acme                # ...trust only grants whose tenant claim is this
    trust_email: true             # users may be linked by verified email (bob below); false: by subject only
    clients: [desk-agent]         # clients that may present this provider's grants (default: any)
    scopes: [docs:read, docs:write]   # scopes its grants may carry (default: any)
    default_scope: docs:read      # granted when a grant has no scope
    default_resource: https://docs.example.com/mcp

clients:
  - client_id: desk-agent
    auth_method: client_secret_basic
    secret_file: /run/secrets/desk-agent    # at least 32 characters: openssl rand -hex 32
  - client_id: https://agent.example.com
    auth_method: private_key_jwt
    keys:
      jwks_uri: https://agent.example.com/jwks.json
    algorithms: [ES256]

pseudonym_key_file: /run/secrets/pseudonym-key   # needed for email links: head -c 32 /dev/urandom | base64

users:
  - name: alice                   # a-z 0-9 . _ -, at most 64
    links:
      - identity_provider: corp
        subject: 00u1a2b3c4d5e6f7 # the person's sub at the identity provider
  - name: bob
    links:
      - identity_provider: corp
        email: bob@example.com    # only with trust_email, and only if email_verified is true

policies:
  - name: people-docs
    identity_provider: corp       # instead of issuer
    match:
      users: [alice, bob]         # or all_users: true
      clients: [desk-agent]       # optional: which clients may act for them
    resources: [https://docs.example.com/mcp]
    scopes:
      allowed: [docs:read]
      default: [docs:read]
    token_ttl: 5m
    backend: default

id_jag:
  require_resource: false                   # refuse grants without a resource claim
  max_assertion_lifetime: 5m                # exp - iat of an ID-JAG
  max_client_assertion_lifetime: 5m         # private_key_jwt assertions
```

### Clients by metadata document (CIMD)

Instead of registering every client, you can accept clients whose `client_id` is the https URL of a **Client ID
Metadata Document** (draft-ietf-oauth-client-id-metadata-document). The gateway fetches the document, checks it and
verifies the client's `private_key_jwt` assertion with the keys it publishes. It is off by default:

```yaml
# fragment: add to a complete configuration
cimd:
  enabled: true
  allowed_hosts: [agents.example.com, "*.partner.example"]   # required
  # allow_query: false        # a query in client_id URLs
  # max_document_bytes: 5120
  # fetch_timeout: 5s
  # min_cache_ttl: 5m         # documents are cached for their Cache-Control max-age, within these bounds
  # max_cache_ttl: 24h
  # denied_clients: []        # revoke individual document clients
  # rate_limit: {per_second: 5, burst: 20}   # per client_id host, before any fetch; 10x that in total
```

- **Only `private_key_jwt`.** An ID-JAG needs an authenticated client, so documents must declare
  `token_endpoint_auth_method: private_key_jwt` with `jwks` or `jwks_uri`, and list
  `urn:ietf:params:oauth:grant-type:jwt-bearer` in `grant_types`.
- **Hosts.** `allowed_hosts` is required: exact host names, or `*.example.com` for any subdomain (not the apex;
  a wildcard needs at least two labels, and may not cover the gateway's own host). `jwks_uri` hosts follow the same
  rule. Never allow a wildcard on shared hosting (`*.github.io`, `*.vercel.app` and the like): anyone could publish a
  document there. Fetches are SSRF-safe: https only, no redirects, no private, loopback or special-use addresses,
  bounded size and time. They go direct: `HTTPS_PROXY` is not used for documents. `allow_loopback` (with
  `insecure_dev`) is for local testing only.
- **Pin your clients.** An identity provider without `clients`, or a policy without `match.clients`, accepts any
  document client on the allowed hosts that the identity provider issues an ID-JAG to. List the URLs you expect.
- **Naming them.** A document client may be listed in an identity provider's `clients` and a policy's
  `match.clients` by its URL, like a registered client. A registered client's id may not itself be a URL that
  `cimd` would accept, so removing a registration never turns it into a document client. A `client_id` may not
  equal (ignoring case of scheme and host and a trailing slash) a resource, an issuer, or this server's issuer or
  token endpoint.
- **Abuse limits.** A document is fetched only after the ID-JAG verifies for that `client_id` (signed by a
  configured identity provider, for this server), so no one can make the gateway fetch documents without a grant
  issued to that client. Until the client has authenticated, any refusal of the grant is only `invalid_client`
  ("client authentication failed"), even while an identity provider's keys are unreachable; the reason is in the
  gateway's log, with the claimed client. (Response times can still differ between unknown and configured
  issuers.) Fetches of documents and key sets are also rate-limited per host and in total
  (`rate_limit`); a fetch over the limit is a 503 to retry, and clients whose documents are cached are unaffected. Assertion `jti`s
  of all document clients share one replay store, stored only after the signature verifies.
- **One spelling.** A `client_id` with a default, empty or zero-padded port, an empty query, percent-encoding or an
  empty path segment is not accepted, so a trusted or denied id can't be reached by an equivalent URL. `denied_clients` entries are compared
  ignoring the case of scheme and host and a trailing slash.
- **Revocation.** Add a client to `denied_clients`. SSH certificate re-checks accept a document client while `cimd`
  is enabled, its host allowed and the client not denied; they do not fetch the document again.
- **The identity provider still decides.** The client must be the ID-JAG's `client_id`; people, policies and
  scopes apply exactly as for registered clients.
- A document that can't be fetched gets `invalid_client` with HTTP 503, so the client retries; failures are
  remembered briefly so one client can't make the gateway fetch repeatedly. The verification is oauth-wag's
  `go/cimd`.

### Configuration rules

- **Issuers and clients.**
    - An issuer URL appears in `issuers` (agents) or in `identity_providers` (people), never both.
    - Client ids may not start with `wag:`, which is reserved for agents' tokens, and may not equal an issuer.
    - Lists, `sub_prefix` and similar keys that are present but empty are errors, so an empty `${VAR}` can't drop a
      restriction.
- **Client assertions** (`private_key_jwt`) name the gateway's issuer identifier as their only `aud`: a string or a
  one-member array, never the token endpoint (draft-ietf-oauth-rfc7523bis, against audience injection). With
  `replay.type: memory`, each key client's `jti`s are kept in a store of its own.
- **Secrets** are form-encoded in HTTP Basic (RFC 6749 2.3.1), so a raw `+` reads as a space. Hex secrets avoid that.
- **Names.** Identity provider names must differ from issuer names. Every client in `clients` lists, and every
  user in `users` lists, must be defined.
- **Identity providers.** An identity provider that serves many tenants in one issuer must set `multi_tenant` and
  `tenant`. Otherwise a grant carrying a `tenant` claim is refused. The claim name `tenant` is fixed by the draft.
- **Users.** A person is linked by subject first, then by email. Email links need `trust_email` on the identity
  provider, `email_verified: true` in the grant, and a `pseudonym_key_file`: tokens and downstream claims record a
  keyed id of the link, never the address. Email is compared without regard to case. The same subject or
  email may not be linked to two users.
- **Policies for people:**
    - They use `users` / `all_users` and `clients`. Agent matchers (`workspace`, `agent_id`, ...) are refused, and
      so are `users` and `clients` in policies for agents.
    - Their resources are the only resources an ID-JAG may name.
    - Their backend must issue tokens for people (see below).
- **Choosing the resource.** If the grant names one resource, that one is used. If it names none, the identity
  provider's `default_resource` is used. If it names several, the client must send `resource`.
- **Scope.** The grant's scopes are first narrowed by the identity provider's `scopes` and the request's `scope`.
  The policy's `scopes` then apply as for agents. A policy's scopes must lie within its identity provider's
  `scopes`, if that list is set.

## What the token says

The default `jwt` backend issues an RFC 9068 access token for the person:

```json
{
  "iss": "https://wag.example.com",
  "sub": "alice",
  "aud": "https://docs.example.com/mcp",
  "client_id": "desk-agent",
  "act": {"sub": "desk-agent"},
  "scope": "docs:read",
  "idjag": {
    "identity_provider": "corp",
    "iss": "https://acme.okta.com",
    "sub": "00u1a2b3c4d5e6f7",
    "user": "alice",
    "client_id": "desk-agent",
    "policy": "people-docs"
  }
}
```

`sub` is the local user name. User names never contain `:`, so a person's token never collides with an agent's
`<registration>:<sub>`. `act` (RFC 8693) records the client acting for the person. A `jwt` backend with
`subject: original` can't tell users from agents, so it can't serve policies for people.

Resource servers built with `protectedresource` refuse tokens issued for people unless you set `AcceptPeople: true`.
A server written for agents therefore never sees one.

```go
v := &protectedresource.Verifier{Issuer: gw, Audiences: []string{resource}, Keys: ks, AcceptPeople: true}
c, err := v.Verify(ctx, token)
if c.Person != nil { /* c.Subject is the user, c.Act.Subject the client */ }
```

## Backends

| Backend | People | Details |
| --- | --- | --- |
| `jwt` (default, `subject: prefixed`) | yes: `sub` is the local user, `act` the client | [above](#what-the-token-says) |
| Vault / OpenBao (`mode: token`) | yes: a per-person login JWT (`params.vault_role`) or child token (`params.vault_policies`) that records the client | [Vault](../backends/vault.md#for-people-id-jag), [guide](vault.md) |
| SSH certificates (`vault`, `mode: ssh`) | yes: the person's own principals, with the client in the key id | [SSH](../backends/ssh.md#for-people-id-jag), [guide](ssh.md) |
| AWS | yes: the policy's own role (`params.aws_role_arn`), the user as source identity, session named `<user>+<client>` | [AWS](../backends/aws.md#for-people-id-jag), [guide](aws.md) |
| Google Cloud | yes: `person@<identity provider>:<user>` as a federated principal, impersonating `params.gcp_person_service_account` (or the federated token) | [Google Cloud](../backends/gcp.md#for-people-id-jag), [guide](gcp.md) |
| Keycloak / Ory Hydra (`grant: jwt_bearer`) | yes: an assertion for `person@<identity provider>:<user>`, scope capped by `params.upstream_scope` | [Keycloak / Hydra](../backends/upstream.md#for-people-id-jag), [guide](keycloak-hydra.md) |
| Keycloak / Ory Hydra (`grant: client_credentials`) | no: it would give every person one shared identity | |
| `jwt` with `subject: original` | no: it can't tell users from agents | |
| Microsoft Entra ID (`mode: on_behalf_of`) | not for ID-JAGs: Entra's on-behalf-of flow needs the person's own Entra access token, and an ID-JAG isn't one. People signed in with Entra use a token exchange instead | [People signed in with Entra](entra-obo.md) |

The configuration check refuses a policy for people that uses a backend without support, and one that doesn't set
the backend's people parameter, so people never fall back to the agents' default role, policies, service account or
scope.

## Logs

Every issued token is logged with an `audit` line naming the person and the client:

```json
{"msg":"token issued","profile":"idjag","identity_provider":"corp","client":"desk-agent","user":"alice",
 "audit":"person alice via client desk-agent","policy":"people-docs","resource":"https://docs.example.com/mcp",...}
```

A refusal never says whether a person exists at the identity provider, or whether they are linked. Every refusal of
the form "this person may not" is the same `access_denied`, whether the person is unlinked, filtered out by the identity
provider's settings, or has no policy for the resource. The reason is in the log. The price: a linked person whose
client asks for a scope the policy doesn't allow gets `access_denied` rather than `invalid_scope`.

With `replay.type: redis`, grants and client assertions share one store. Run Redis with
`maxmemory-policy noeviction`: under memory pressure it then refuses new entries (the gateway answers 503) instead of
evicting `jti`s, which would let a grant be used twice.

## Metadata

With identity providers configured, `/.well-known/oauth-authorization-server` lists:

- both grant profiles, `urn:ietf:params:oauth:grant-profile:wag` and `urn:ietf:params:oauth:grant-profile:id-jag`;
- the client authentication methods in use (`none` for WAGs, plus `client_secret_basic` and/or `private_key_jwt`);
- the client assertion algorithms;
- `client_id_metadata_document_supported: true` when `cimd` is enabled.

It never lists the identity providers you trust.
