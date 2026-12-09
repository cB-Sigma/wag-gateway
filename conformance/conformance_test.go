package conformance_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cB-Sigma/wag-gateway/config"
	"github.com/cB-Sigma/wag-gateway/conformance"
	"github.com/cB-Sigma/wag-gateway/mockissuer"
)

// TestGatewayConforms runs the suite against an in-process wag-gateway that
// trusts a mock issuer by JWKS URL.
func TestGatewayConforms(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	var wip *mockissuer.Issuer
	issSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { wip.Handler().ServeHTTP(w, r) }))
	defer issSrv.Close()
	var err error
	wip, err = mockissuer.New(issSrv.URL+"/issuers/conf", nil)
	if err != nil {
		t.Fatal(err)
	}

	const gw = "http://gateway.test"
	yml := `
issuer: ` + gw + `
insecure_dev: true
signing: {generate: true}
issuers:
  - name: conf
    issuer: ` + wip.IssuerURL() + `
    keys:
      discovery: true
      min_refetch_interval: 1s
policies:
  - name: conf
    issuer: conf
    match: {workspace: [wrkspc_conformance]}
    resources: [https://mcp.example.com/mcp]
    scopes: {allowed: [read], default: [read]}
`
	f, err := config.Parse([]byte(yml))
	if err != nil {
		t.Fatal(err)
	}
	rt, err := config.Build(context.Background(), f, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	gwSrv := httptest.NewServer(rt.Handler)
	defer gwSrv.Close()

	results, err := conformance.Run(context.Background(), conformance.Target{
		TokenEndpoint:      gwSrv.URL + "/token",
		Audience:           gw,
		Resource:           "https://mcp.example.com/mcp",
		DisallowedResource: "https://other.example.com/mcp",
		Scope:              "read",
		DisallowedScope:    "admin",
		SubjectPrefix:      "wimse://conformance.test/agent/",
		Claims:             map[string]any{"workspace": "wrkspc_conformance"},
	}, wip)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range results {
		if !r.Pass {
			t.Errorf("%s: %s", r.ID, r.Detail)
		}
	}
	p, fl, s := conformance.Summary(results)
	t.Logf("passed %d, failed %d, skipped %d", p, fl, s)
	if p < 20 {
		t.Fatalf("only %d cases passed", p)
	}
}
