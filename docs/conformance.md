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
