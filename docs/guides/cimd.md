# CIMD clients

With ID-JAG, the client acting for a person must authenticate. Instead of registering every client in `clients`, the
gateway can accept clients whose `client_id` is the `https` URL of a **Client ID Metadata Document**
(draft-ietf-oauth-client-id-metadata-document). The gateway fetches the document, checks it, and verifies the
client's `private_key_jwt` assertion with the keys it publishes. It is off by default. The rules are listed in
[People (ID-JAG)](id-jag.md#clients-by-metadata-document-cimd); this page is the set-up.

!!! note "What has been tested"
    Document fetching and validation are oauth-wag's `go/cimd`, run against its shared test vectors and the
    gateway's own tests. The `wag` tool can't sign client assertions, so there is no command-line test below.

## Configuration

```yaml
issuer: https://wag.example.com
listen: ":8080"

signing:
  key_file: /run/secrets/wag-signing-key.pem

identity_providers:
  - name: corp
    issuer: https://acme.okta.com
    keys: {discovery: true}
    clients:                                   # pin the document clients you expect
      - https://agents.example.com/desk-agent.json

cimd:
  enabled: true
  allowed_hosts: [agents.example.com]          # required; *.example.com for subdomains, never shared hosting
  # denied_clients: [https://agents.example.com/old-agent.json]   # revocation

users:
  - name: alice
    links: [{identity_provider: corp, subject: 00u1a2b3c4d5e6f7}]

policies:
  - name: people-docs
    identity_provider: corp
    match:
      users: [alice]
      clients: [https://agents.example.com/desk-agent.json]
    resources: [https://docs.example.com/mcp]
    scopes: {allowed: [docs:read], default: [docs:read]}
    token_ttl: 5m
```

`clients` may stay empty when `cimd` is enabled. Without `clients` on the identity provider and `match.clients` on the
policy, any document client on the allowed hosts that the identity provider issues an ID-JAG to is accepted: list
the URLs you expect.

## The client's side

Publish the document at exactly its `client_id` URL (`https`, no redirects, at most 5120 bytes by default):

```json
{
  "client_id": "https://agents.example.com/desk-agent.json",
  "client_name": "Desk agent",
  "token_endpoint_auth_method": "private_key_jwt",
  "grant_types": ["urn:ietf:params:oauth:grant-type:jwt-bearer"],
  "jwks_uri": "https://agents.example.com/desk-agent-jwks.json"
}
```

- `client_id` must equal the URL it is fetched from, in one canonical spelling (no default port, empty query,
  percent-encoding or empty path segment).
- `jwks` inline or `jwks_uri` on an allowed host; no `client_secret`.
- Caching follows `Cache-Control: max-age`, between `min_cache_ttl` (5m) and `max_cache_ttl` (24h).

The client then calls the token endpoint with a client assertion instead of a secret:

```http
POST /token
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer
&assertion=<ID-JAG whose client_id is https://agents.example.com/desk-agent.json>
&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer
&client_assertion=<JWT: iss = sub = the client_id URL, aud = https://wag.example.com, jti, exp within 5 minutes>
```

The assertion's `aud` is the gateway's issuer identifier (a string or one-element array), never the token endpoint.

## Check it

```sh
curl -s https://wag.example.com/.well-known/oauth-authorization-server | jq '{client_id_metadata_document_supported, token_endpoint_auth_methods_supported}'
```

shows `client_id_metadata_document_supported: true` and `private_key_jwt` among the methods.

**Success:** the client gets `HTTP 200` with the person's token; the log line names the client by its URL
(`"audit":"person alice via client https://agents.example.com/desk-agent.json"`).

**Failure:**

| Answer | Cause |
| --- | --- |
| `invalid_client` (401), "client authentication failed" | anything wrong before the client has authenticated: the ID-JAG doesn't verify, the client isn't on an allowed host, the assertion is bad. The real reason is in the log (`ID-JAG refused before the client's document was fetched`, with `grant_reason`, or the client authentication error). |
| `invalid_client` (503, retry) | the document or key set can't be fetched right now, or the per-host fetch limit was reached |
| `access_denied` | the client authenticated, but the person isn't linked or no policy allows this person with this client |

To revoke one client, add its URL to `cimd.denied_clients` and restart.
