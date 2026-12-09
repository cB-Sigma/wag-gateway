package upstream

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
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

func personReq(params map[string]string) *backend.Request {
	return &backend.Request{Person: &backend.Person{User: "alice", IdentityProvider: "corp", Issuer: "https://idp.example.com",
		Subject: "00u-alice", ClientID: "desk"}, Policy: "people", Resource: "https://api.example.com",
		Scopes: []string{"profile", "email", "read"}, TTL: 5 * time.Minute, Params: params}
}

func TestPersonJWTBearer(t *testing.T) {
	ks, _ := signing.Generate("ES256")
	srv, got := server(t, 200, map[string]any{"access_token": "kc-person", "token_type": "Bearer", "expires_in": 300})
	b, err := New("kc", Config{TokenEndpoint: srv.URL + "/token", ClientID: "gw", ClientAuth: AuthNone, Scope: "agents-scope",
		Assertion: Assertion{Audience: "https://kc.example.com/realms/r"}}, "https://wag.example.com", ks, false)
	if err != nil {
		t.Fatal(err)
	}
	b.http.Transport = srv.Client().Transport
	if !b.SupportsPeople() || b.PeopleParam() != "upstream_scope" {
		t.Fatal("jwt_bearer upstream must serve people with upstream_scope")
	}
	tok, err := b.Issue(context.Background(), personReq(map[string]string{"upstream_scope": "profile  email"}))
	if err != nil || tok.AccessToken != "kc-person" || tok.ExpiresIn != 5*time.Minute {
		t.Fatalf("%v %+v", err, tok)
	}
	// The upstream returned no scope: the token reports exactly what was
	// sent (granted within upstream_scope), never all granted scopes.
	if strings.Join(tok.Scopes, " ") != "profile email" {
		t.Fatalf("reported scopes %v", tok.Scopes)
	}
	f := (*got)[0].form
	if f.Get("scope") != "profile email" || f.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
		t.Fatalf("form %v", f)
	}
	c := claims(t, ks, f.Get("assertion"))
	act, _ := c["act"].(map[string]any)
	if c["sub"] != "person@corp:alice" || c["subject_type"] != "person" || c["client_id"] != "desk" || act["sub"] != "desk" ||
		c["idjag_identity_provider"] != "corp" || c["idjag_sub"] != "00u-alice" || c["idjag_user"] != "alice" ||
		c["aud"] != "https://kc.example.com/realms/r" || c["scope"] != "profile email" {
		t.Fatalf("assertion %v", c)
	}
	exp, iat := c["exp"].(float64), c["iat"].(float64)
	if exp-iat != 60 {
		t.Fatalf("assertion lifetime %v", exp-iat)
	}
	for _, k := range []string{"wag_sub", "wag_registration", "idjag_tenant", "idjag_email_link"} {
		if _, ok := c[k]; ok {
			t.Fatalf("unexpected %s in %v", k, c)
		}
	}
}

// A person's request never falls back to the agents' scope.
func TestPersonWithoutUpstreamScopeRefused(t *testing.T) {
	ks, _ := signing.Generate("ES256")
	srv, got := server(t, 200, map[string]any{"access_token": "x", "expires_in": 60})
	b, _ := New("kc", Config{TokenEndpoint: srv.URL, ClientID: "gw", ClientAuth: AuthNone, Scope: "agents-scope"}, "https://wag.example.com", ks, false)
	b.http.Transport = srv.Client().Transport
	for _, p := range []map[string]string{nil, {"upstream_scope": "  "}} {
		if _, err := b.Issue(context.Background(), personReq(p)); err == nil {
			t.Fatalf("person without upstream_scope accepted (%v)", p)
		}
	}
	bad := personReq(map[string]string{"upstream_scope": "x"})
	bad.Person.ClientID = ""
	if _, err := b.Issue(context.Background(), bad); err == nil {
		t.Fatal("person without client accepted")
	}
	both := personReq(map[string]string{"upstream_scope": "x"})
	both.Grant = &wag.Grant{}
	if _, err := b.Issue(context.Background(), both); err == nil {
		t.Fatal("request with both a person and a grant accepted")
	}
	if len(*got) != 0 {
		t.Fatal("upstream called")
	}
}

func TestPersonRefusedUpstream(t *testing.T) {
	ks, _ := signing.Generate("ES256")
	srv, _ := server(t, 400, map[string]any{"error": "invalid_grant"})
	b, _ := New("kc", Config{TokenEndpoint: srv.URL, ClientID: "gw", ClientAuth: AuthNone}, "https://wag.example.com", ks, false)
	b.http.Transport = srv.Client().Transport
	_, err := b.Issue(context.Background(), personReq(map[string]string{"upstream_scope": "profile"}))
	if be := backend.ToOAuth(err); be.Code != wag.CodeInvalidGrant {
		t.Fatalf("%v", err)
	}
}

func TestClientCredentialsNoPeople(t *testing.T) {
	ks, _ := signing.Generate("ES256")
	srv, got := server(t, 200, map[string]any{"access_token": "x", "expires_in": 60})
	b, _ := New("hy", Config{TokenEndpoint: srv.URL, ClientID: "gw", ClientAuth: AuthPrivateKeyJWT, Grant: GrantClientCredentials}, "https://wag.example.com", ks, false)
	b.http.Transport = srv.Client().Transport
	if b.SupportsPeople() {
		t.Fatal("client_credentials claims to serve people")
	}
	if _, err := b.Issue(context.Background(), personReq(map[string]string{"upstream_scope": "profile"})); err == nil || len(*got) != 0 {
		t.Fatal("client_credentials issued for a person")
	}
}

// Agents: without upstream_scope, config.scope (or the granted scopes) is
// sent as before; with it, the granted scopes within it.
func TestAgentScopes(t *testing.T) {
	ks, _ := signing.Generate("ES256")
	srv, got := server(t, 200, map[string]any{"access_token": "x", "expires_in": 60})
	b, _ := New("kc", Config{TokenEndpoint: srv.URL, ClientID: "gw", ClientAuth: AuthNone, Scope: "cfg read"}, "https://wag.example.com", ks, false)
	b.http.Transport = srv.Client().Transport
	r := req()
	r.Scopes = []string{"read", "write"}
	tok, err := b.Issue(context.Background(), r)
	if err != nil || tok.Scopes != nil { // unchanged: the server reports the granted scopes
		t.Fatalf("%v %+v", err, tok)
	}
	r.Params = map[string]string{"upstream_scope": "read other"}
	tok, err = b.Issue(context.Background(), r)
	if err != nil || strings.Join(tok.Scopes, " ") != "read" {
		t.Fatalf("%v %+v", err, tok)
	}
	if (*got)[0].form.Get("scope") != "cfg read" || (*got)[1].form.Get("scope") != "read" {
		t.Fatalf("%v / %v", (*got)[0].form, (*got)[1].form)
	}
	c := claims(t, ks, (*got)[0].form.Get("assertion"))
	if c["subject_type"] != "agent" || c["sub"] != "acme:agent/1" {
		t.Fatalf("agent assertion %v", c)
	}
	// Nothing granted within upstream_scope: invalid_scope, nothing sent.
	r.Params = map[string]string{"upstream_scope": "other"}
	_, err = b.Issue(context.Background(), r)
	if e := backend.ToOAuth(err); e.Code != wag.CodeInvalidScope || len(*got) != 2 {
		t.Fatalf("%v", err)
	}
}

// A capped request refuses a token with scopes beyond those sent, and
// reports the upstream's own (narrower) scope.
func TestUpstreamScopeBeyondRequestRefused(t *testing.T) {
	ks, _ := signing.Generate("ES256")
	for scope, ok := range map[string]bool{"profile": true, "profile email": false, "admin": false} {
		srv, _ := server(t, 200, map[string]any{"access_token": "x", "expires_in": 60, "scope": scope})
		b, _ := New("kc", Config{TokenEndpoint: srv.URL, ClientID: "gw", ClientAuth: AuthNone}, "https://wag.example.com", ks, false)
		b.http.Transport = srv.Client().Transport
		tok, err := b.Issue(context.Background(), personReq(map[string]string{"upstream_scope": "profile"}))
		if (err == nil) != ok {
			t.Errorf("returned %q: %v", scope, err)
		}
		if ok && strings.Join(tok.Scopes, " ") != scope {
			t.Errorf("reported %v", tok.Scopes)
		}
	}
}

// Agents and people share the assertion's iss, key and aud; the upstream
// tells them apart only by sub (and subject_type). A person's sub has '@'
// before its first ':', which no registration name (an agent's prefix) has.
func TestAgentAndPersonShareAudienceDifferBySub(t *testing.T) {
	ks, _ := signing.Generate("ES256")
	srv, got := server(t, 200, map[string]any{"access_token": "x", "expires_in": 60})
	b, _ := New("kc", Config{TokenEndpoint: srv.URL, ClientID: "gw", ClientAuth: AuthNone}, "https://wag.example.com", ks, false)
	b.http.Transport = srv.Client().Transport
	if _, err := b.Issue(context.Background(), req()); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Issue(context.Background(), personReq(map[string]string{"upstream_scope": "profile"})); err != nil {
		t.Fatal(err)
	}
	a, p := claims(t, ks, (*got)[0].form.Get("assertion")), claims(t, ks, (*got)[1].form.Get("assertion"))
	if a["aud"] != p["aud"] || a["iss"] != p["iss"] {
		t.Fatalf("agent %v / person %v", a, p)
	}
	as, ps := a["sub"].(string), p["sub"].(string)
	aPrefix, _, _ := strings.Cut(as, ":")
	pPrefix, _, _ := strings.Cut(ps, ":")
	if as == ps || strings.Contains(aPrefix, "@") || !strings.Contains(pPrefix, "@") ||
		a["subject_type"] != "agent" || p["subject_type"] != "person" {
		t.Fatalf("agent sub %q / person sub %q", as, ps)
	}
}

func TestCheckPolicy(t *testing.T) {
	ks, _ := signing.Generate("ES256")
	b, _ := New("kc", Config{TokenEndpoint: "https://kc/token", ClientID: "gw", ClientAuth: AuthNone}, "https://wag.example.com", ks, false)
	for v, ok := range map[string]bool{"profile": true, "a b": true, "": false, " ": false, `a"b`: false} {
		if err := b.CheckPolicy("p", time.Minute, map[string]string{"upstream_scope": v}); (err == nil) != ok {
			t.Errorf("%q: %v", v, err)
		}
	}
	if err := b.CheckPolicy("p", time.Minute, nil); err != nil {
		t.Fatal(err)
	}
	if err := b.CheckPolicy("p", time.Minute, map[string]string{"upstream_scopes": "profile"}); err == nil {
		t.Fatal("unknown param accepted")
	}
}

// Keycloak adds the client's default client scopes to every token: accepted
// (and reported as returned) only when listed in extra_scopes_allowed.
func TestExtraScopesAllowed(t *testing.T) {
	ks, _ := signing.Generate("ES256")
	for _, tc := range []struct {
		extra []string
		ok    bool
	}{{nil, false}, {[]string{"email"}, false}, {[]string{"email", "profile"}, true}} {
		srv, got := server(t, 200, map[string]any{"access_token": "x", "expires_in": 60, "scope": "email profile"})
		b, err := New("kc", Config{TokenEndpoint: srv.URL, ClientID: "gw", ClientAuth: AuthNone, ExtraScopesAllowed: tc.extra}, "https://wag.example.com", ks, false)
		if err != nil {
			t.Fatal(err)
		}
		b.http.Transport = srv.Client().Transport
		tok, err := b.Issue(context.Background(), personReq(map[string]string{"upstream_scope": "email"}))
		if (err == nil) != tc.ok {
			t.Fatalf("extra %v: %v", tc.extra, err)
		}
		if (*got)[0].form.Get("scope") != "email" {
			t.Fatalf("sent %q", (*got)[0].form.Get("scope"))
		}
		if tc.ok && strings.Join(tok.Scopes, " ") != "email profile" {
			t.Fatalf("reported %v", tok.Scopes)
		}
	}
	if _, err := New("kc", Config{TokenEndpoint: "https://kc/t", ClientID: "gw", ClientAuth: AuthNone, ExtraScopesAllowed: []string{"a b"}}, "https://wag.example.com", ks, false); err == nil {
		t.Fatal("bad extra_scopes_allowed accepted")
	}
}

// Nothing granted (a policy without default scopes) is the administrator's
// to fix; a requested scope outside upstream_scope is the client's.
func TestEmptyIntersectionActor(t *testing.T) {
	ks, _ := signing.Generate("ES256")
	b, _ := New("kc", Config{TokenEndpoint: "https://kc/t", ClientID: "gw", ClientAuth: AuthNone}, "https://wag.example.com", ks, false)
	r := personReq(map[string]string{"upstream_scope": "profile"})
	r.Scopes = []string{"read"}
	if e := backend.ToOAuth(func() error { _, err := b.Issue(context.Background(), r); return err }()); e.Code != wag.CodeInvalidScope || e.Actor != wag.ActorClient {
		t.Fatalf("%+v", e)
	}
	r.Scopes = nil
	if e := backend.ToOAuth(func() error { _, err := b.Issue(context.Background(), r); return err }()); e.Code != wag.CodeInvalidScope || e.Actor != wag.ActorAdministrator {
		t.Fatalf("%+v", e)
	}
}

func TestDefaultsOverlap(t *testing.T) {
	p := map[string]string{"upstream_scope": "a b"}
	if DefaultsOverlap(p, []string{"c", "b"}) != nil || DefaultsOverlap(p, nil) != nil || DefaultsOverlap(nil, []string{"c"}) != nil {
		t.Fatal("overlap refused")
	}
	if DefaultsOverlap(p, []string{"c"}) == nil {
		t.Fatal("disjoint defaults accepted")
	}
}
