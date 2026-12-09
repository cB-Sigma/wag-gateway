# Go library

The validator is an importable package with no gateway internals: `github.com/cB-Sigma/wag-gateway/wag` and
`github.com/cB-Sigma/wag-gateway/wag/keys`. Dependencies: `go-jose/v4` and `golang.org/x/sync`.

```go
import (
	"github.com/cB-Sigma/wag-gateway/replay"
	"github.com/cB-Sigma/wag-gateway/wag"
	"github.com/cB-Sigma/wag-gateway/wag/keys"
)

src, _ := keys.NewRemote(keys.RemoteOptions{
	Issuer:    "https://identity.anthropic.com/issuers/iss_abc",
	Discovery: true,
})
v, err := wag.New([]wag.Registration{{
	Name:   "acme",
	Issuer: "https://identity.anthropic.com/issuers/iss_abc",
	Keys:   src,
}}, wag.Options{
	Audiences: []string{"https://auth.example.com"},
	Replay:    replay.NewMemory(0), // or replay.NewRedis(client, "")
})

g, err := v.Check(ctx, assertion) // validate, do not consume the jti
if err != nil {
	e := wag.AsError(err) // e.Code (invalid_grant...), e.Reason (stable), e.ErrorDescription()
}
// ... your policy, using g.Agent (issuer, tenant, sub), g.Workspace, g.AgentID, g.Claims ...
err = v.Consume(ctx, g) // single use; or call v.Validate for Check+Consume
```

- `Reason` codes are stable and shared with the language-neutral test vectors of
  [cB-Sigma/oauth-wag](https://github.com/cB-Sigma/oauth-wag), which also provides Python, TypeScript and Rust
  libraries. The Go package is expected to move there; this import path will keep working until then.
- `wag.ProfileClaudeTag` accepts Claude Tag tokens (see [Claude Tag](guides/claude-tag.md)).
- `mockissuer` signs valid and broken grants for your tests.
