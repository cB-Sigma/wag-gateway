# The `wag` command-line tool

`wag` is a toolbox for Workload Authorization Grants (WAG), for anyone building either side: a platform that issues
grants or an authorization server that accepts them. Every command takes `-json`; the exit status is 0 for OK, 1 when
the grant, server or check fails, 2 for usage errors.

```sh
go install github.com/cB-Sigma/wag-gateway/cmd/wag@latest
```

## decode

Shows the header and claims and flags every rule the grant breaks, without verifying the signature.

```sh
wag decode eyJhbGciOi...                 # or: pbpaste | wag decode -
wag decode -aud https://auth.example.com token.txt
```

```
ERROR   typ_invalid          typ is "JWT"; a WAG has typ oauth-wag+jwt
ERROR   claim_missing        jti is required; acceptors use it to refuse replays
INFO    aud_array            aud is a one-element array (Anthropic's form); the draft uses a single string
```

Finding codes match the reason codes of the validator and the oauth-wag test vectors.

## verify

Verifies the signature and every claim against the real issuer, exactly as wag-gateway would, without spending the
`jti`.

```sh
wag verify -aud https://auth.example.com \
  -issuer https://identity.anthropic.com/issuers/iss_abc token.txt
wag verify -profile claude-tag -tenant-claim tenant -tenant org_01... \
  -issuer https://identity.anthropic.com/agents -aud https://auth.example.com token.txt
```

Without `-issuer` it trusts the token's own `iss` (and says so): useful for debugging, never as a security check.

## mint

Signs test grants with a mock issuer: valid ones, or deliberately broken ones.

```sh
wag mint -aud https://auth.example.com -claim workspace=wrkspc_1 -seed demo
wag mint -seed demo -print-jwks                # the JWK Set to configure in your server
wag mint -aud https://auth.example.com -alg none -typ JWT -no-jti -cnf -lifetime 1h -extra-aud https://x
```

## redeem

Sends a jwt-bearer token request and shows the response (the access token is shortened).

```sh
wag mint -aud https://auth.example.com | wag redeem -resource https://mcp.example.com/mcp https://auth.example.com/token
```

## check

Lints metadata. Give it an MCP server URL to follow its protected resource metadata (RFC 9728) to the authorization
server, or give it the authorization server's issuer directly.

```sh
wag check https://mcp.example.com/mcp
wag check https://auth.example.com
```

It checks that the authorization server advertises `urn:ietf:params:oauth:grant-type:jwt-bearer` and
`urn:ietf:params:oauth:grant-profile:wag`, that `issuer` matches, that the token endpoint is https, and that the
protected resource lists an authorization server.

## conformance

The [conformance suite](conformance.md), with the same flags as `wag-conformance`.
