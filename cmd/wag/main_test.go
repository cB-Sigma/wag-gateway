package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cB-Sigma/wag-gateway/config"
	"github.com/cB-Sigma/wag-gateway/mockissuer"
)

func runCmd(stdin string, args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, strings.NewReader(stdin), &out, &errb)
	return code, out.String(), errb.String()
}

func TestMintDecode(t *testing.T) {
	code, tok, _ := runCmd("", "mint", "-aud", "https://as.example.com", "-seed", "x")
	if code != 0 || strings.Count(strings.TrimSpace(tok), ".") != 2 {
		t.Fatalf("%d %q", code, tok)
	}
	code, out, _ := runCmd(tok, "decode", "-json", "-aud", "https://as.example.com")
	if code != 0 {
		t.Fatalf("decode valid: %d %s", code, out)
	}
	var r struct {
		Findings []struct{ Severity, Code string }
	}
	_ = json.Unmarshal([]byte(out), &r)
	for _, f := range r.Findings {
		if f.Severity == "error" {
			t.Fatalf("unexpected error finding %v", f)
		}
	}
	_, bad, _ := runCmd("", "mint", "-aud", "https://as.example.com", "-typ", "", "-no-jti")
	code, out, _ = runCmd(bad, "decode", "-json")
	if code != 1 || !strings.Contains(out, "typ_invalid") || !strings.Contains(out, "claim_missing") {
		t.Fatalf("%d %s", code, out)
	}
	if code, _, _ := runCmd("", "decode"); code != 2 {
		t.Fatal("missing token should be a usage error")
	}
	if code, _, _ := runCmd("", "nope"); code != 2 {
		t.Fatal("unknown command")
	}
}

// TestVerifyRedeemCheck runs a gateway and a mock issuer in-process.
func TestVerifyRedeemCheck(t *testing.T) {
	var wip *mockissuer.Issuer
	iss := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { wip.Handler().ServeHTTP(w, r) }))
	defer iss.Close()
	wip, _ = mockissuer.New(iss.URL+"/issuers/t", []byte("seed"))
	var f *config.File

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gwURL := "http://" + l.Addr().String()
	f, err = config.Parse([]byte(`
issuer: ` + gwURL + `
insecure_dev: true
signing: {generate: true}
issuers:
  - name: t
    issuer: ` + wip.IssuerURL() + `
    keys: {discovery: true}
policies:
  - name: p
    issuer: t
    match: {workspace: [w1]}
    resources: [https://mcp.example.com/mcp]
`))
	if err != nil {
		t.Fatal(err)
	}
	rt, err := config.Build(context.Background(), f, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	gw := httptest.NewUnstartedServer(rt.Handler)
	gw.Listener.Close()
	gw.Listener = l
	gw.Start()
	defer gw.Close()

	tok, _ := wip.Mint("agent/1", gwURL, map[string]any{"workspace": "w1"})
	code, out, errs := runCmd(tok, "verify", "-json", "-aud", gwURL, "-issuer", wip.IssuerURL(), "-insecure-http")
	if code != 0 || !strings.Contains(out, `"valid": true`) {
		t.Fatalf("verify: %d %s %s", code, out, errs)
	}
	bad, _ := wip.Mint("agent/1", "https://other.example", nil)
	code, out, _ = runCmd(bad, "verify", "-json", "-aud", gwURL, "-issuer", wip.IssuerURL(), "-insecure-http")
	if code != 1 || !strings.Contains(out, "aud_mismatch") {
		t.Fatalf("verify bad: %d %s", code, out)
	}
	code, out, _ = runCmd(tok, "redeem", "-json", "-resource", "https://mcp.example.com/mcp", gwURL+"/token")
	if code != 0 || !strings.Contains(out, "access_token") {
		t.Fatalf("redeem: %d %s", code, out)
	}
	code, out, _ = runCmd(tok, "redeem", "-json", "-resource", "https://mcp.example.com/mcp", gwURL+"/token")
	if code != 1 || !strings.Contains(out, "invalid_grant") {
		t.Fatalf("replayed redeem: %d %s", code, out)
	}
	code, out, _ = runCmd("", "check", "-json", "-insecure-http", gwURL)
	if code != 0 || !strings.Contains(out, `"ok": true`) {
		t.Fatalf("check: %d %s", code, out)
	}
}
