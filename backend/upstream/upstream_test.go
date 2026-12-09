package upstream

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/cB-Sigma/wag-gateway/backend"
	"github.com/cB-Sigma/wag-gateway/signing"
	"github.com/cB-Sigma/wag-gateway/wag"
)

type seen struct {
	form  url.Values
	user  string
	pass  string
	basic bool
}

func server(t *testing.T, status int, resp map[string]any) (*httptest.Server, *[]seen) {
	t.Helper()
	var got []seen
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		u, p, ok := r.BasicAuth()
		got = append(got, seen{form: r.PostForm, user: u, pass: p, basic: ok})
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(srv.Close)
	return srv, &got
}

func secretFile(t *testing.T) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), "secret")
	_ = os.WriteFile(f, []byte("s3cr3t+/=\n"), 0o600)
	return f
}

func req() *backend.Request {
	return &backend.Request{Grant: &wag.Grant{Workspace: "w1", AgentID: "a1"}, Agent: wag.AgentKey{Issuer: "https://wip", Subject: "agent/1"},
		Registration: "acme", Policy: "p", Resource: "https://api.example.com", Scopes: []string{"read"}, TTL: 5 * time.Minute}
}

func claims(t *testing.T, ks *signing.Keyset, tok string) map[string]any {
	t.Helper()
	jws, err := jose.ParseSignedCompact(tok, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range ks.PublicKeys() {
		if p, err := jws.Verify(k.Key); err == nil {
			var c map[string]any
			_ = json.Unmarshal(p, &c)
			return c
		}
	}
	t.Fatal("assertion not signed by the gateway")
	return nil
}

func TestJWTBearerWithBasicAuth(t *testing.T) {
	ks, _ := signing.Generate("ES256")
	srv, got := server(t, 200, map[string]any{"access_token": "kc-token", "token_type": "Bearer", "expires_in": 300, "scope": "read"})
	b, err := New("kc", Config{TokenEndpoint: srv.URL + "/token", ClientID: "wag gw", ClientSecretFile: secretFile(t),
		Assertion: Assertion{Audience: "https://kc.example.com/realms/agents"}, SendResource: true}, "https://wag.example.com", ks, false)
	if err != nil {
		t.Fatal(err)
	}
	b.http.Transport = srv.Client().Transport
	tok, err := b.Issue(context.Background(), req())
	if err != nil {
		t.Fatal(err)
	}
	if tok.AccessToken != "kc-token" || tok.ExpiresIn != 5*time.Minute || tok.LifetimeSetDownstream {
		t.Fatalf("%+v", tok)
	}
	s := (*got)[0]
	if !s.basic || s.user != "wag+gw" || s.pass != "s3cr3t%2B%2F%3D" {
		t.Fatalf("basic auth %q %q", s.user, s.pass)
	}
	if s.form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" || s.form.Get("resource") != "https://api.example.com" || s.form.Get("scope") != "read" {
		t.Fatalf("%v", s.form)
	}
	c := claims(t, ks, s.form.Get("assertion"))
	if c["iss"] != "https://wag.example.com" || c["sub"] != "acme:agent/1" || c["aud"] != "https://kc.example.com/realms/agents" || c["wag_workspace"] != "w1" {
		t.Fatalf("assertion %v", c)
	}
	if _, ok := c["nickname"]; ok {
		t.Fatal("nickname forwarded")
	}
}

func TestPrivateKeyJWTClientCredentials(t *testing.T) {
	ks, _ := signing.Generate("ES256")
	srv, got := server(t, 200, map[string]any{"access_token": "hy", "expires_in": 3600})
	b, err := New("hydra", Config{TokenEndpoint: srv.URL + "/oauth2/token", ClientID: "gw", ClientAuth: AuthPrivateKeyJWT, Grant: GrantClientCredentials}, "https://wag.example.com", ks, false)
	if err != nil {
		t.Fatal(err)
	}
	b.http.Transport = srv.Client().Transport
	if _, err := b.Issue(context.Background(), req()); err != nil {
		t.Fatal(err)
	}
	f := (*got)[0].form
	if f.Get("grant_type") != "client_credentials" || f.Get("assertion") != "" {
		t.Fatalf("%v", f)
	}
	c := claims(t, ks, f.Get("client_assertion"))
	if c["iss"] != "gw" || c["aud"] != srv.URL+"/oauth2/token" {
		t.Fatalf("%v", c)
	}
}

func TestErrorsMapped(t *testing.T) {
	ks, _ := signing.Generate("ES256")
	for status, want := range map[int]string{400: "refused", 503: "temporary", 302: "other"} {
		srv, _ := server(t, status, map[string]any{"error": "invalid_grant"})
		b, _ := New("u", Config{TokenEndpoint: srv.URL, ClientID: "gw", ClientAuth: AuthNone}, "https://wag.example.com", ks, false)
		b.http.Transport = srv.Client().Transport
		_, err := b.Issue(context.Background(), req())
		be := backend.ToOAuth(err)
		got := map[string]string{wag.CodeInvalidGrant: "refused", wag.CodeTemporarilyUnavailable: "temporary", wag.CodeServerError: "other"}[be.Code]
		if got != want {
			t.Errorf("status %d: %s (%v)", status, be.Code, err)
		}
	}
	srv, _ := server(t, 200, map[string]any{"access_token": "x", "expires_in": 60, "token_type": "DPoP"})
	b, _ := New("u", Config{TokenEndpoint: srv.URL, ClientID: "gw", ClientAuth: AuthNone}, "https://wag.example.com", ks, false)
	b.http.Transport = srv.Client().Transport
	if _, err := b.Issue(context.Background(), req()); err == nil {
		t.Fatal("DPoP token accepted")
	}
}

func TestConfigValidation(t *testing.T) {
	ks, _ := signing.Generate("ES256")
	bad := []Config{
		{TokenEndpoint: "http://kc/token", ClientID: "a", ClientAuth: AuthNone},
		{TokenEndpoint: "https://kc/token", ClientAuth: AuthNone},
		{TokenEndpoint: "https://kc/token", ClientID: "a"},
		{TokenEndpoint: "https://kc/token", ClientID: "a", ClientAuth: AuthNone, Grant: GrantClientCredentials},
		{TokenEndpoint: "https://kc/token", ClientID: "a", ClientAuth: AuthNone, Grant: "password"},
		{TokenEndpoint: "https://kc/token", ClientID: "a", ClientAuth: AuthNone, Assertion: Assertion{Lifetime: time.Hour}},
	}
	for i, c := range bad {
		if _, err := New("u", c, "https://wag.example.com", ks, false); err == nil {
			t.Errorf("case %d accepted", i)
		}
	}
}

func TestHugeExpiresInRefused(t *testing.T) {
	ks, _ := signing.Generate("ES256")
	for _, v := range []int64{315360000, 9223372037, -1} {
		srv, _ := server(t, 200, map[string]any{"access_token": "x", "expires_in": v})
		b, _ := New("u", Config{TokenEndpoint: srv.URL, ClientID: "gw", ClientAuth: AuthNone, AcceptDownstreamLifetime: true}, "https://wag.example.com", ks, false)
		b.http.Transport = srv.Client().Transport
		if _, err := b.Issue(context.Background(), req()); err == nil {
			t.Errorf("expires_in %d accepted", v)
		}
	}
}
