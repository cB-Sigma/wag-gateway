# Quick start

This gets a gateway running locally, issues a test Workload Authorization Grant (WAG) with the mock issuer, and
exchanges it for an access token. It takes about five minutes.

## 1. Build

```sh
git clone https://github.com/cB-Sigma/wag-gateway
cd wag-gateway
make build        # bin/wag-gateway, bin/wag-conformance
```

Or use the container image `ghcr.io/cb-sigma/wag-gateway` (distroless, non-root).

## 2. A signing key

The gateway signs the access tokens it issues (and, for some backends, its own login assertions).

```sh
./bin/wag-gateway keygen > signing.pem     # P-256 (ES256); use -alg EdDSA for Ed25519
```

## 3. Configuration

Save as `config.yaml`. It trusts one issuer and allows agents of one workspace to get tokens for one MCP server.

```yaml
issuer: https://wag.example.com      # this gateway; agents' grants must name it in aud
listen: ":8080"

signing:
  key_file: ./signing.pem

replay:
  type: memory                       # use redis when you run more than one instance

issuers:
  - name: acme
    issuer: https://identity.anthropic.com/issuers/iss_REPLACE_ME
    keys:
      discovery: true                # fetch keys from the issuer's OpenID configuration

policies:
  - name: acme-ticket-triage
    issuer: acme
    match:
      workspace: [wrkspc_REPLACE_ME]
    resources: [https://mcp.example.com/mcp]
    scopes:
      allowed: [tickets:read, comments:write]
      default: [tickets:read]
    token_ttl: 5m
```

Check it, then run:

```sh
./bin/wag-gateway check -config config.yaml
./bin/wag-gateway serve -config config.yaml
```

The gateway publishes:

| Path | What |
| --- | --- |
| `POST /token` | the token endpoint |
| `/.well-known/oauth-authorization-server` | RFC 8414 metadata, advertising `urn:ietf:params:oauth:grant-profile:wag` |
| `/.well-known/openid-configuration` | discovery for systems that trust the gateway's own issuer (Vault, Entra) |
| `/jwks.json` | the gateway's public keys |
| `/healthz`, `/readyz` | health and readiness (readiness pings Redis when used) |

Put it behind TLS at `https://wag.example.com` (a reverse proxy, or `tls:` in the config).

## 4. Try it without a real platform

The conformance tool serves a mock Workload Identity Provider and sends real grants to your gateway. For a local run,
let the gateway trust the mock issuer over plain HTTP (development only):

```yaml
# dev.yaml
issuer: http://127.0.0.1:8080
listen: 127.0.0.1:8080
insecure_dev: true            # allows http URLs and a generated key; never in production
signing: {generate: true}
issuers:
  - name: mock
    issuer: http://127.0.0.1:9000/issuers/mock
    keys: {discovery: true}
policies:
  - name: mock
    issuer: mock
    match: {workspace: [wrkspc_demo]}
    resources: [https://mcp.example.com/mcp]
    scopes: {allowed: [read], default: [read]}
```

```sh
./bin/wag-gateway serve -config dev.yaml &
./bin/wag-conformance \
  -issuer-url http://127.0.0.1:9000/issuers/mock -listen 127.0.0.1:9000 -wait 3s \
  -token-endpoint http://127.0.0.1:8080/token -audience http://127.0.0.1:8080 \
  -resource https://mcp.example.com/mcp -scope read -disallowed-scope admin \
  -claim workspace=wrkspc_demo
```

You should see 24 cases pass (one is skipped because `dev.yaml` pins no tenant). Each line is one check: a valid
grant gets a token; a grant with the wrong `typ`, `alg: none`, an unknown issuer, a tampered signature, an expired
`exp`, a reused `jti` and so on is refused with the right OAuth error. See [Conformance suite](conformance.md).

## Next

- Connect a real platform: [Claude Managed Agents](guides/claude-managed-agents.md) or [Claude Tag](guides/claude-tag.md).
- Put it in front of an MCP server: [MCP servers](guides/mcp.md).
- Choose a backend: [Backends](backends/index.md).
- Every setting: [Configuration](configuration.md).
