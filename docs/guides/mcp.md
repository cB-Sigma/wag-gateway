# MCP servers

The [MCP workload identity federation extension](https://github.com/modelcontextprotocol/ext-auth/blob/main/specification/experimental/workload-identity-federation.mdx)
lets an MCP client present a Workload Authorization Grant (WAG) to the authorization server of an MCP server.
wag-gateway is that authorization server, and its default `jwt` backend issues the tokens. Your MCP server only has
to:

1. publish RFC 9728 protected resource metadata that lists wag-gateway, and
2. accept the gateway's access tokens: verify the signature with the gateway's JWKS, `iss`, `aud` (your MCP
   server's URL), `exp` and `typ: at+jwt`.

## Gateway configuration

```yaml
issuer: https://wag.example.com
listen: ":8080"

signing:
  key_file: /run/secrets/wag-signing-key.pem

issuers:
  - name: acme
    issuer: https://identity.anthropic.com/issuers/iss_abcdefghijklmnopqrstuv
    keys: {discovery: true}

backends:
  - name: default
    type: jwt                                # RFC 9068 access tokens, aud = the resource

policies:
  - name: tickets-mcp
    issuer: acme
    match: {workspace: [wrkspc_01JwQvzr7rXLA5AGx3HKfFUJ]}
    resources: [https://mcp.example.com/mcp] # exactly the resource in your MCP server's metadata
    scopes:
      allowed: [tickets:read, comments:write]
      default: [tickets:read]
    token_ttl: 5m
```

People (ID-JAG) get the same kind of token, with `sub` the local user and `act` the client; see
[ID-JAG with Okta](idjag-okta.md). A Go server built with `protectedresource` accepts them only with
`AcceptPeople: true`.

## In Go

Package `protectedresource` does both.

```go
import (
	"net/http"

	"github.com/cB-Sigma/wag-gateway/protectedresource"
	"github.com/cB-Sigma/wag-gateway/wag/keys"
)

const resource = "https://mcp.example.com/mcp"

func main() {
	gwKeys, _ := keys.NewRemote(keys.RemoteOptions{
		Issuer: "https://wag.example.com", Discovery: true,
	})
	v := &protectedresource.Verifier{
		Issuer:    "https://wag.example.com",
		Audiences: []string{resource},
		Keys:      gwKeys,
	}
	metaPath, _ := protectedresource.MetadataPath(resource)
	metaURL, _ := protectedresource.MetadataURL(resource)

	mux := http.NewServeMux()
	mux.Handle("GET "+metaPath, protectedresource.Metadata{
		Resource:             resource,
		AuthorizationServers: []string{"https://wag.example.com"},
		ScopesSupported:      []string{"tickets:read", "comments:write"},
	}.Handler())
	mux.Handle("/mcp", protectedresource.Middleware(v, metaURL, mcpHandler))
	_ = http.ListenAndServe(":8081", mux)
}
```

Inside the handler, `protectedresource.FromContext(r.Context())` returns the token's claims: `sub`, `scope`, and a
`wag` object with the agent's issuer, `sub`, tenant, workspace, agent id, platform, and the gateway policy that
admitted it. A request without a valid token gets `401` with
`WWW-Authenticate: Bearer resource_metadata="..."`, which is how MCP clients find the gateway.

## In other languages

Any RFC 9068 / JWT library works. Configure it with:

| Setting | Value |
| --- | --- |
| JWKS | `https://wag.example.com/jwks.json` (or discovery at the issuer) |
| Algorithms | ES256 and EdDSA |
| Issuer | the gateway's `issuer` |
| Audience | your MCP server's resource URL, exactly as in your metadata |
| `typ` | `at+jwt` |

The [cB-Sigma/oauth-wag](https://github.com/cB-Sigma/oauth-wag) project provides WAG libraries and helpers for Python,
TypeScript and Rust.

## Test it

```sh
wag check https://mcp.example.com/mcp      # the MCP metadata, then the gateway's metadata
TOKEN=$(wag mint -seed staging -aud https://wag.example.com -claim workspace=wrkspc_01JwQvzr7rXLA5AGx3HKfFUJ |
  wag redeem -json -resource https://mcp.example.com/mcp https://wag.example.com/token | jq -r .body.access_token)
curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $TOKEN" https://mcp.example.com/mcp
curl -si https://mcp.example.com/mcp | grep -i www-authenticate   # without a token: 401 and resource_metadata
```

The grant comes from a [stand-in issuer](index.md#stand-in-issuer) on a staging gateway. **Success:** the MCP server
answers the request; `wag check` exits 0. **Failure:** `401` from the MCP server with a valid-looking token usually
means the audience differs (the token's `aud` is exactly the requested `resource`) or the server doesn't trust the
gateway's issuer or keys. The [mcp-server example](https://github.com/cB-Sigma/wag-gateway/tree/main/examples/mcp-server)
runs this against a protected Go server in CI.
