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
	"os"
	"path/filepath"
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

// TestMintIDJAGRedeem: an ID-JAG from mint-idjag, redeemed with client
// authentication, at an in-process gateway.
func TestMintIDJAGRedeem(t *testing.T) {
	dir := t.TempDir()
	code, jwks, _ := runCmd("", "mint-idjag", "-seed", "idp", "-iss", "https://idp.example.com", "-print-jwks")
	if code != 0 {
		t.Fatal("print-jwks failed")
	}
	const secret = "a-client-secret-of-at-least-32-bytes-0123"
	for name, b := range map[string]string{"idp.jwks": jwks, "secret": secret + "\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	gwURL := "https://wag.example.com"
	f, err := config.Parse([]byte(`
issuer: ` + gwURL + `
insecure_dev: true
signing: {generate: true}
policies:
  - name: people
    identity_provider: corp
    match: {users: [alice]}
    resources: [https://docs.example.com]
    scopes: {allowed: [docs:read], default: [docs:read]}
identity_providers:
  - name: corp
    issuer: https://idp.example.com
    keys: {jwks_file: ` + filepath.Join(dir, "idp.jwks") + `}
clients:
  - client_id: desk
    auth_method: client_secret_basic
    secret_file: ` + filepath.Join(dir, "secret") + `
users:
  - name: alice
    links: [{identity_provider: corp, subject: 00u-alice}]
`))
	if err != nil {
		t.Fatal(err)
	}
	rt, err := config.Build(context.Background(), f, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	gw := httptest.NewServer(rt.Handler)
	defer gw.Close()

	if code, _, _ := runCmd("", "mint-idjag", "-aud", gwURL, "-client-id", "desk"); code != 2 {
		t.Fatal("missing -sub accepted")
	}
	mint := func(sub string) string {
		code, tok, errs := runCmd("", "mint-idjag", "-seed", "idp", "-sub", sub, "-aud", gwURL, "-client-id", "desk", "-scope", "docs:read", "-resource", "https://docs.example.com")
		if code != 0 {
			t.Fatalf("mint-idjag: %s", errs)
		}
		return tok
	}
	tok := mint("00u-alice")
	code, out, _ := runCmd(tok, "decode", "-json")
	if !strings.Contains(out, "oauth-id-jag+jwt") || !strings.Contains(out, `"client_id": "desk"`) {
		t.Fatalf("decode: %d %s", code, out)
	}
	secretFile := filepath.Join(dir, "secret")
	code, out, _ = runCmd(tok, "redeem", "-json", "-client-id", "desk", "-client-secret-file", secretFile, gw.URL+"/token")
	if code != 0 || !strings.Contains(out, "access_token") {
		t.Fatalf("redeem: %d %s", code, out)
	}
	if strings.Contains(out, secret) {
		t.Fatal("secret printed")
	}
	// Without client authentication the ID-JAG is refused.
	code, out, _ = runCmd(mint("00u-alice"), "redeem", "-json", gw.URL+"/token")
	if code != 1 || !strings.Contains(out, "invalid_client") {
		t.Fatalf("unauthenticated: %d %s", code, out)
	}
	// An unlinked person is refused.
	code, out, _ = runCmd(mint("00u-mallory"), "redeem", "-json", "-client-id", "desk", "-client-secret-file", secretFile, gw.URL+"/token")
	if code != 1 || !strings.Contains(out, "access_denied") {
		t.Fatalf("unlinked: %d %s", code, out)
	}
	if code, _, _ := runCmd(tok, "redeem", "-client-id", "desk", gw.URL+"/token"); code != 2 {
		t.Fatal("-client-id without a secret file accepted")
	}
}

// redeem never follows a redirect, and sends client credentials only over
// https or to a loopback host.
func TestRedeemNoRedirectAndHTTPSOnly(t *testing.T) {
	var followed bool
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { followed = true }))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/token", http.StatusTemporaryRedirect)
	}))
	defer redir.Close()
	secretFile := filepath.Join(t.TempDir(), "secret")
	_ = os.WriteFile(secretFile, []byte("a-secret"), 0o600)
	code, out, _ := runCmd("tok", "redeem", "-json", "-client-id", "c", "-client-secret-file", secretFile, redir.URL+"/token")
	if code != 1 || followed || !strings.Contains(out, "307") {
		t.Fatalf("redirect: %d followed=%v %s", code, followed, out)
	}
	for _, u := range []string{"http://auth.example.com/token", "http://10.0.0.1/token", "ftp://auth.example.com/token"} {
		if code, _, errs := runCmd("tok", "redeem", "-client-id", "c", "-client-secret-file", secretFile, u); code != 2 || !strings.Contains(errs, "https") {
			t.Errorf("%s: %d %s", u, code, errs)
		}
	}
	if !isLoopback("127.0.0.1") || !isLoopback("::1") || !isLoopback("LOCALHOST") || isLoopback("localhost.example.com") {
		t.Fatal("isLoopback")
	}
}

func TestMintIDJAGSeedWarning(t *testing.T) {
	_, _, errs := runCmd("", "mint-idjag", "-seed", "x", "-print-jwks")
	if !strings.Contains(errs, "anyone who knows the seed") {
		t.Fatalf("no warning: %q", errs)
	}
	_, _, errs = runCmd("", "mint-idjag", "-print-jwks")
	if errs != "" {
		t.Fatalf("warning without -seed: %q", errs)
	}
}
