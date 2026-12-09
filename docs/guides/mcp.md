# MCP servers

The [MCP workload identity federation extension](https://github.com/modelcontextprotocol/ext-auth/blob/main/specification/experimental/workload-identity-federation.mdx)
lets an MCP client present a Workload Authorization Grant (WAG) to the authorization server of an MCP server.
wag-gateway is that authorization server. Your MCP server only has to:

1. publish RFC 9728 protected resource metadata that lists wag-gateway, and
2. accept the gateway's access tokens: verify the signature with the gateway's JWKS, `iss`, `aud` (your MCP
   server's URL), `exp` and `typ: at+jwt`.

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
