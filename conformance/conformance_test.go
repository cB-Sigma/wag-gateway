package conformance_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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
	var wip, idp *mockissuer.Issuer
	issSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { mockissuer.Serve(wip, idp).ServeHTTP(w, r) }))
	defer issSrv.Close()
	var err error
	wip, err = mockissuer.New(issSrv.URL+"/issuers/conf", nil)
	if err != nil {
		t.Fatal(err)
	}
	// go/idjag accepts only https identity provider issuers, so the mock
	// IdP gets an https name and its keys are configured inline.
	idp, err = mockissuer.New("https://idp.conformance.test", nil)
	if err != nil {
		t.Fatal(err)
	}

	const gw = "http://localhost" // http is accepted for loopback only
	const secret = "conformance-secret-0123456789-abcdef"
	secretFile := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secretFile, []byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}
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
  - name: conf-people
    identity_provider: conf-idp
    match: {users: [conformance-user]}
    resources: [https://docs.example.com/mcp]
identity_providers:
  - name: conf-idp
    issuer: ` + idp.IssuerURL() + `
    algorithms: [ES256, EdDSA, RS256]
    keys:
      jwks: ` + string(idp.JWKS()) + `
clients:
  - client_id: conformance-client
    auth_method: client_secret_basic
    secret_file: ` + secretFile + `
users:
  - name: conformance-user
    links: [{identity_provider: conf-idp, subject: person-1}]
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
		IDJAG: &conformance.IDJAGTarget{IDP: idp, Subject: "person-1", ClientID: "conformance-client", ClientSecret: secret,
			Resource: "https://docs.example.com/mcp"},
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
	for _, r := range results {
		if r.Skipped && strings.HasPrefix(r.ID, "idjag-") {
			t.Errorf("%s skipped", r.ID)
		}
	}
	if p < 30 {
		t.Fatalf("only %d cases passed", p)
	}
}
