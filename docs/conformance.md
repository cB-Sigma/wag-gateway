# Conformance suite

`wag-conformance` checks any authorization server that accepts Workload Authorization Grants (WAG), not only this
one. It serves a mock Workload Identity Provider, signs valid and deliberately broken grants, sends them to your token
endpoint, and checks the responses.

## Run

1. Configure your server to trust the mock issuer by URL (discovery or JWKS URL), so key rotation can be tested, and
   to allow agents with the claims you pass (`-claim`) to get a token for `-resource`.
2. Run:

```sh
wag-conformance \
  -issuer-url https://wip.test.example.com/issuers/conf -listen :9443 -tls-cert cert.pem -tls-key key.pem \
  -token-endpoint https://as.example.com/token -audience https://as.example.com \
  -resource https://mcp.example.com/mcp -scope read -disallowed-scope admin \
  -claim workspace=wrkspc_conformance
```

`-print-config` prints the issuer URL and JWK Set to configure; `-seed` keeps the first key stable across runs;
`-skip-rotation` for servers with an inline JWK Set; `-tenant-claim` enables the tenant case; `-json` for CI. The exit
status is non-zero if any case fails.

## Cases

| Id | Expectation |
| --- | --- |
| `valid`, `unseen-agent`, `aud-string` | token issued, no refresh token |
| `typ-missing`, `typ-jwt` | `invalid_grant` |
| `alg-none`, `alg-hs256` | `invalid_grant` |
| `untrusted-issuer`, `tampered-signature`, `unregistered-key` | `invalid_grant` |
| `aud-mismatch`, `aud-array-two` | `invalid_grant` |
| `expired`, `not-yet-valid`, `lifetime-too-long` | `invalid_grant` |
| `missing-jti`, `missing-sub`, `cnf-present` | `invalid_grant` |
| `replay` | first accepted, second `invalid_grant` |
| `tenant-mismatch` | `invalid_grant` |
| `no-resource`, `resource-not-allowed` | `invalid_target` (or `invalid_request` for no resource) |
| `scope-not-allowed` | `invalid_scope` |
| `wrong-grant-type` | `unsupported_grant_type` |
| `idjag-valid` | ID-JAG: token issued |
| `idjag-no-client-auth`, `idjag-wrong-secret` | `invalid_client` |
| `idjag-client-mismatch`, `idjag-typ-jwt`, `idjag-typ-wag`, `idjag-aud-mismatch`, `idjag-expired`, `idjag-cnf` | `invalid_grant` |
| `idjag-bad-signature`, `idjag-other-issuers-key`, `idjag-alg-none` | `invalid_grant` |
| `idjag-unknown-person` | `access_denied` (or `invalid_grant`) |
| `idjag-actor-token` | `invalid_request` |
| `idjag-replay` | first accepted, second `invalid_grant` |
| `kid-rotation` | after rotation, a grant with the new `kid` is accepted |

The cases include the scenarios of [oktadev/wag-dev](https://wag-dev.vercel.app) (tagged `oktadev:*`). CI runs the
suite against wag-gateway on every change.

## As a Go package

```go
results, err := conformance.Run(ctx, conformance.Target{
	TokenEndpoint: "https://as.example.com/token",
	Audience:      "https://as.example.com",
	Resource:      "https://mcp.example.com/mcp",
	Claims:        map[string]any{"workspace": "wrkspc_conformance"},
}, issuer) // issuer: *mockissuer.Issuer the server trusts
```

## ID-JAG cases

The `idjag-*` cases check acceptance of Identity Assertion JWT Authorization Grants (a client acting for a person;
see [People (ID-JAG)](guides/id-jag.md)). They run only when you pass all four of `-idjag-subject`, `-idjag-client-id`, `-idjag-client-secret-file` and `-idjag-resource`; passing only some is an error.

To set them up, configure the server under test as follows:

1. Trust the second mock issuer as an **enterprise identity provider**, with discovery or its JWKS URL. It is
   served next to the first, at `-idjag-issuer-url`, which defaults to `-issuer-url` followed by `/idp`.
   `-print-config` prints both. One issuer is never both kinds.
   An identity provider's issuer must be an `https://` URL; wag-gateway with `insecure_dev` also accepts `http://`
   on `localhost`, `127.0.0.1` or `[::1]`. When the mock issuers run over plain http elsewhere, give the identity
   provider an https name with `-idjag-issuer-url` (for example `https://idp.conformance.test`) and configure its
   keys inline with the `jwks` that `-print-config` prints; the server under test never fetches them.
2. Link one subject to a local user.
3. Register a `client_secret_basic` client that may act for that user.
4. Allow that user and client a resource.

Then add:

```sh
  -idjag-subject person-1 -idjag-client-id conformance-client \
  -idjag-client-secret-file client-secret.txt -idjag-resource https://docs.example.com/mcp
```

For wag-gateway, that is:

```yaml
# fragment: add to a complete configuration
identity_providers:
  - name: conf-idp
    issuer: https://wip.test.example.com/issuers/conf/idp   # the -idjag-issuer-url
    algorithms: [ES256, EdDSA, RS256]
    keys: {discovery: true}
clients:
  - client_id: conformance-client
    auth_method: client_secret_basic
    secret_file: /run/secrets/conformance-client
users:
  - name: conformance-user
    links: [{identity_provider: conf-idp, subject: person-1}]
policies:
  - name: conf-people
    identity_provider: conf-idp
    match: {users: [conformance-user]}
    resources: [https://docs.example.com/mcp]
```

