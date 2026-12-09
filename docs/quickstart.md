# Quick start

From nothing to a working access token in a few minutes, on your own machine. You install the gateway, let it trust a
**mock issuer** (the `wag` command-line tool, standing in for an agent platform such as Claude Managed Agents), mint
a Workload Authorization Grant (WAG) and exchange it for the gateway's own signed JWT. No account anywhere is needed.

You need Linux or macOS with `curl`, and `jq` for one optional step. On Windows, install the binaries as in
[Install](install.md); the commands are the same.

## 1. Install

```sh
curl -fsSL https://raw.githubusercontent.com/cB-Sigma/wag-gateway/main/scripts/install.sh | sh
export PATH="$HOME/.local/bin:$PATH"
wag-gateway version
```

This puts `wag-gateway`, `wag` and `wag-conformance` from the latest release in `~/.local/bin`, after checking them
against the release's checksums. [Install](install.md) has the other ways: by hand, `go install`, or the container
image. Step 3 shows how to run the gateway in the container instead.

## 2. A signing key and a mock issuer

```sh
mkdir quickstart && cd quickstart
wag-gateway keygen > signing.pem                          # the gateway's own key (P-256, ES256)
wag mint -seed quickstart -print-jwks > issuer-jwks.json  # the mock issuer's public keys
```

`wag mint` signs grants as a mock issuer, `https://wip.example.com/issuers/test` by default. With `-seed`, its key is
derived from the seed, so the key set you just saved matches every grant you mint with the same seed. Anyone who
knows the seed can mint such grants: never trust a mock issuer outside a test.

## 3. Configure

Save as `gateway.yaml`:

```yaml
issuer: https://wag.example.com     # this gateway's name; grants must name it in aud
listen: 127.0.0.1:8080              # plain HTTP on this machine only

signing:
  key_file: ./signing.pem

issuers:
  - name: mock                      # wag's mock issuer, not a real platform
    issuer: https://wip.example.com/issuers/test
    keys:
      jwks_file: ./issuer-jwks.json

policies:
  - name: quickstart
    issuer: mock
    match:
      workspace: [wrkspc_demo]      # only agents of this workspace
    resources: [https://mcp.example.com/mcp]
    scopes:
      allowed: [tickets:read, comments:write]
      default: [tickets:read]
    token_ttl: 5m
```

The `issuer` is an identifier, not where the gateway listens: in production it is the public `https` URL in front of
the gateway. Here the gateway listens on plain HTTP on localhost, which needs no `insecure_dev`.

```sh
wag-gateway check -config gateway.yaml     # prints: configuration OK
wag-gateway serve -config gateway.yaml &   # JSON logs on stderr
```

??? note "Or run the gateway in its container"
    Instead of `wag-gateway serve`, with Docker:

    ```sh
    docker run --rm -d --name wag-gateway -p 127.0.0.1:8080:8080 -e WAG_LISTEN=:8080 \
      -v "$PWD:/quickstart:ro" -w /quickstart ghcr.io/cb-sigma/wag-gateway:latest serve -config gateway.yaml
    ```

    `WAG_LISTEN` overrides `listen`: inside the container the gateway must listen on all interfaces. Docker publishes
    the port on this machine only. Stop it with `docker stop wag-gateway`. The `wag` commands below run on your machine
    as before.

## 4. Get a token

Mint a grant for an agent of workspace `wrkspc_demo`, and redeem it at the token endpoint:

```sh
wag mint -seed quickstart -aud https://wag.example.com -claim workspace=wrkspc_demo > grant.jwt
wag redeem -resource https://mcp.example.com/mcp http://127.0.0.1:8080/token < grant.jwt
```

```
HTTP 200
{
  "access_token": "eyJhbGciOiJFUzI1NiIsImtp... (789 bytes)",
  "expires_in": 300,
  "scope": "tickets:read",
  "token_type": "Bearer"
}
```

That is the whole protocol: one `POST /token` with `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`, the
grant as `assertion` and the `resource` the token is for. No client id, no secret.

To see what's inside the token (`-json` prints the full response):

```sh
wag mint -seed quickstart -aud https://wag.example.com -claim workspace=wrkspc_demo |
  wag redeem -json -resource https://mcp.example.com/mcp http://127.0.0.1:8080/token |
  jq -r .body.access_token |
  jq -R 'split(".")[1] | gsub("-";"+") | gsub("_";"/") | @base64d | fromjson'
```

```json
{
  "iss": "https://wag.example.com",
  "sub": "mock:wimse://wip.example.com/issuers/test/agent/agent_1",
  "aud": "https://mcp.example.com/mcp",
  "client_id": "wag:mock",
  "scope": "tickets:read",
  "wag": {"iss": "https://wip.example.com/issuers/test", "sub": "wimse://wip.example.com/issuers/test/agent/agent_1",
          "workspace": "wrkspc_demo", "registration": "mock", "policy": "quickstart"},
  "...": "exp, iat, nbf, jti"
}
```

A resource server verifies it with the gateway's keys at `/jwks.json` ([MCP servers](guides/mcp.md)).

## 5. Watch it refuse

Every refusal is an OAuth error with a description that says who must act. Try:

| Command | Answer |
| --- | --- |
| `wag redeem -resource https://mcp.example.com/mcp http://127.0.0.1:8080/token < grant.jwt` (the same grant again) | `invalid_grant`: assertion has already been used (jti replay) |
| `wag mint -seed quickstart -aud https://wag.example.com -claim workspace=wrkspc_other \| wag redeem -resource https://mcp.example.com/mcp http://127.0.0.1:8080/token` | `invalid_grant`: no policy allows this agent |
| `... -claim workspace=wrkspc_demo \| wag redeem -resource https://other.example.com ...` | `invalid_target`: this agent may not obtain tokens for the requested resource |
| `... \| wag redeem -resource https://mcp.example.com/mcp -scope admin ...` | `invalid_scope`: a requested scope is not allowed for this agent |
| `wag mint -seed attacker ... \| wag redeem ...` (a key the gateway doesn't trust) | `invalid_grant`: assertion signature is invalid |
| `wag mint -offset -2m ... \| wag redeem ...` (an expired grant) | `invalid_grant`: assertion has expired |

The gateway's log has one JSON line per request: `token issued` with the agent, policy and resource, or
`token refused` with a stable `reason` code. [Troubleshooting](reference/troubleshooting.md) lists them all.

Stop the gateway with `kill %1` (or `pkill wag-gateway`).

## 6. Optional: the conformance suite

`wag-conformance` serves its own mock issuer and sends 24 kinds of valid and broken grants to the gateway. It needs
an issuer the gateway fetches keys from over HTTP, so this configuration uses `insecure_dev` (never in production).
Save as `dev.yaml`:

```yaml
issuer: http://127.0.0.1:8080
listen: 127.0.0.1:8080
insecure_dev: true            # allows http URLs and a generated key; never in production
signing: {generate: true}
issuers:
  - name: mock
    issuer: http://127.0.0.1:9000/issuers/mock
    keys: {discovery: true, min_refetch_interval: 1s}   # retry soon: the mock issuer starts after the gateway
policies:
  - name: mock
    issuer: mock
    match: {workspace: [wrkspc_demo]}
    resources: [https://mcp.example.com/mcp]
    scopes: {allowed: [read], default: [read]}
```

```sh
wag-gateway serve -config dev.yaml &
wag-conformance \
  -issuer-url http://127.0.0.1:9000/issuers/mock -listen 127.0.0.1:9000 -wait 3s \
  -token-endpoint http://127.0.0.1:8080/token -audience http://127.0.0.1:8080 \
  -resource https://mcp.example.com/mcp -scope read -disallowed-scope admin \
  -claim workspace=wrkspc_demo
```

It ends with `24 passed, 0 failed, 16 skipped` (the skipped cases need a tenant pin or an ID-JAG set-up). See
[Conformance suite](conformance.md).

## Next steps

| I want to... | Read |
| --- | --- |
| Accept grants from Claude | [Claude Managed Agents](guides/claude-managed-agents.md), [Claude Tag](guides/claude-tag.md) |
| Accept grants from Defakto or my own platform | [Self-hosted or Defakto issuer](guides/self-hosted-issuer.md) |
| Let an agent act for a signed-in person | [Which grant do I need?](choosing-a-grant.md), then [ID-JAG with Okta, Entra or Keycloak](guides/idjag-okta.md) |
| Protect an MCP server or API with the gateway's tokens | [MCP servers](guides/mcp.md), [Kubernetes](guides/kubernetes.md) |
| Hand out Vault tokens, SSH certificates or cloud credentials | [Vault](guides/vault.md), [SSH](guides/ssh.md), [AWS](guides/aws.md), [Google Cloud](guides/gcp.md), [Keycloak / Hydra](guides/keycloak-hydra.md), [Entra](guides/entra-agents.md) |
| Ask my own policy engine | [External policy (AuthZEN / OPA)](external-policy.md) |
| Run it for real | [Running in production](guides/production.md) |
| Look up a setting or an error | [Configuration reference](reference/configuration.md), [Troubleshooting](reference/troubleshooting.md) |
