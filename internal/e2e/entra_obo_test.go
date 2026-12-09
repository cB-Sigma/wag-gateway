package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/cB-Sigma/wag-gateway/config"
	"github.com/cB-Sigma/wag-gateway/protectedresource"
	"github.com/cB-Sigma/wag-gateway/wag/keys"
)

// A fake Microsoft Entra ID: one tenant's v2.0 OpenID Connect metadata, its
// JWK Set and its token endpoint answering on-behalf-of requests. It is a
// fake: it follows Microsoft's documentation, not observed behaviour.
const (
	entraTID      = "11111111-2222-3333-4444-555555555555"
	entraApp      = "aaaaaaaa-0000-0000-0000-000000000001" // the gateway's app
	entraAzpDesk  = "bbbbbbbb-0000-0000-0000-000000000002" // desk-agent's Entra app
	entraAzpOther = "cccccccc-0000-0000-0000-000000000003" // other-agent's Entra app
	entraAzpDesk2 = "eeeeeeee-0000-0000-0000-000000000006" // a second app of desk-agent
	entraAzpPub   = "ffffffff-0000-0000-0000-000000000007" // a public client app of desk-agent
	oidAlice      = "0a0a0a0a-0000-0000-0000-00000000a11c"
	oidBob        = "0b0b0b0b-0000-0000-0000-000000000b0b"
	oidCarol      = "0c0c0c0c-0000-0000-0000-0000000ca201" // not linked
	oidStepUp     = "0d0d0d0d-0000-0000-0000-00000000000d" // Conditional Access step-up
	graph         = "https://graph.microsoft.com"
	contosoAPI    = "https://api.contoso.example"
	otherID       = "other-agent"
	otherSecret   = "0123456789abcdef0123456789abcdef-other"
	stepUpClaims  = `{"access_token":{"polids":{"essential":true,"values":["00aa00aa-bb11-cc22-dd33-44ee44ee44ee"]}}}`
)

type fakeEntra struct {
	t     *testing.T
	srv   *httptest.Server
	key   *rsa.PrivateKey
	kid   string
	gwURL func() string

	mu    sync.Mutex
	calls []url.Values
}

func newFakeEntra(t *testing.T) *fakeEntra {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeEntra{t: t, key: k, kid: "entra-kid-1"}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /"+entraTID+"/v2.0/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": f.issuer(), "jwks_uri": f.srv.URL + "/" + entraTID + "/discovery/v2.0/keys",
			"token_endpoint": f.srv.URL + "/" + entraTID + "/oauth2/v2.0/token"})
	})
	mux.HandleFunc("GET /"+entraTID+"/discovery/v2.0/keys", func(w http.ResponseWriter, _ *http.Request) {
		jwk := jose.JSONWebKey{Key: &k.PublicKey, KeyID: f.kid, Use: "sig"}
		b, _ := jwk.MarshalJSON()
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		m["issuer"] = f.srv.URL + "/{tenantid}/v2.0" // as Entra publishes it
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{m}})
	})
	mux.HandleFunc("POST /"+entraTID+"/oauth2/v2.0/token", f.token)
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeEntra) issuer() string { return f.srv.URL + "/" + entraTID + "/v2.0" }

func (f *fakeEntra) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeEntra) last() url.Values {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[len(f.calls)-1]
}

func entraErr(w http.ResponseWriter, status int, m map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(m)
}

// token is the OBO token endpoint.
func (f *fakeEntra) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	form := r.PostForm
	f.mu.Lock()
	f.calls = append(f.calls, form)
	n := len(f.calls)
	f.mu.Unlock()
	w.Header().Set("x-ms-request-id", fmt.Sprintf("req-%d", n))
	w.Header().Set("client-request-id", r.Header.Get("client-request-id"))
	if form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" || form.Get("requested_token_use") != "on_behalf_of" ||
		form.Get("client_id") != entraApp || form.Get("client_secret") != "" ||
		form.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
		entraErr(w, 400, map[string]any{"error": "invalid_request", "error_description": "AADSTS900144: bad request"})
		return
	}
	if strings.Contains(form.Get("scope"), "offline_access") {
		entraErr(w, 400, map[string]any{"error": "invalid_scope"})
		return
	}
	// The gateway's own client assertion (federated identity credential).
	if !f.verifyGatewayAssertion(form.Get("client_assertion")) {
		entraErr(w, 401, map[string]any{"error": "invalid_client", "error_description": "AADSTS700213: no matching federated identity record"})
		return
	}
	// The person's token: ours, for the gateway's app.
	jws, err := jose.ParseSignedCompact(form.Get("assertion"), []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		entraErr(w, 400, map[string]any{"error": "invalid_grant"})
		return
	}
	p, err := jws.Verify(&f.key.PublicKey)
	var c map[string]any
	if err != nil || json.Unmarshal(p, &c) != nil || c["aud"] != entraApp {
		entraErr(w, 400, map[string]any{"error": "invalid_grant", "error_description": "AADSTS50013: Assertion failed signature validation."})
		return
	}
	if c["oid"] == oidStepUp {
		entraErr(w, 400, map[string]any{"error": "interaction_required",
			"error_description": "AADSTS50079: Due to a configuration change made by your administrator, you must enroll in multifactor authentication.\r\nTrace ID: t\r\nCorrelation ID: c",
			"error_codes":       []int{50079}, "trace_id": "trace-1", "correlation_id": "corr-1", "claims": stepUpClaims})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"token_type": "Bearer", "scope": form.Get("scope"), "expires_in": 3600, "ext_expires_in": 0,
		"access_token":  fmt.Sprintf("downstream-%d-%s", n, c["oid"]),
		"refresh_token": "REFRESH-TOKEN-MUST-NOT-LEAK",
	})
}

func (f *fakeEntra) verifyGatewayAssertion(a string) bool {
	resp, err := http.Get(f.gwURL() + "/jwks.json")
	if err != nil {
		return false
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	var set jose.JSONWebKeySet
	if json.Unmarshal(b, &set) != nil {
		return false
	}
	jws, err := jose.ParseSignedCompact(a, []jose.SignatureAlgorithm{jose.ES256, jose.EdDSA})
	if err != nil {
		return false
	}
	for _, k := range set.Keys {
		if p, err := jws.Verify(k.Key); err == nil {
			var c map[string]any
			_ = json.Unmarshal(p, &c)
			return c["iss"] == gwIssuer && c["aud"] == "api://AzureADTokenExchange" && c["sub"] == "urn:wag-gateway:backend:obo"
		}
	}
	return false
}

// mint signs an Entra-like v2.0 access token for the gateway's app. A nil
// override removes the claim.
func (f *fakeEntra) mint(oid, azp string, over map[string]any) string {
	f.t.Helper()
	now := time.Now()
	c := map[string]any{
		"aud": entraApp, "iss": f.issuer(), "iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(time.Hour).Unix(),
		"aio": "opaque", "azp": azp, "azpacr": "1", "name": "Person", "oid": oid, "preferred_username": "person@contoso.example",
		"rh": "opaque", "scp": "access_as_user", "sid": "s", "sub": "pairwise-" + oid, "tid": entraTID, "acct": 0,
		"uti": base64.RawURLEncoding.EncodeToString([]byte(oid + now.String())), "ver": "2.0",
	}
	for k, v := range over {
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
	}
	return f.sign(c, nil)
}

func (f *fakeEntra) sign(c map[string]any, key *rsa.PrivateKey) string {
	f.t.Helper()
	if key == nil {
		key = f.key
	}
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", f.kid))
	if err != nil {
		f.t.Fatal(err)
	}
	b, _ := json.Marshal(c)
	o, err := s.Sign(b)
	if err != nil {
		f.t.Fatal(err)
	}
	tok, _ := o.CompactSerialize()
	return tok
}

type entraEnv struct {
	*env
	entra *fakeEntra
	log   *syncBuffer
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func entraYAML(authority string) string {
	return `
  - name: people-graph
    identity_provider: contoso
    match:
      users: [alice, bob]
    resources: [` + graph + `]
    backend: obo
    params:
      entra_scope: https://graph.microsoft.com/User.Read
  - name: people-contoso-api
    identity_provider: contoso
    match:
      users: [alice]
    resources: [` + contosoAPI + `]
    backend: obo
    params:
      entra_scope: api://contoso-api/Orders.Read
  - name: people-docs
    identity_provider: contoso
    match:
      users: [alice]
      clients: [` + secretID + `]
    resources: [` + docs + `]
    scopes:
      allowed: [docs:read]
      default: [docs:read]
    token_ttl: 5m
backends:
  - name: default
    type: jwt
  - name: obo
    type: entra
    config:
      authority: ` + authority + `
      tenant_id: ` + entraTID + `
      client_id: ` + entraApp + `
      mode: on_behalf_of
      credential:
        source: self
pseudonym_key_file: ${WAG_E2E_PSEUDONYM_KEY}
entra_people:
  - name: contoso
    tenant_id: ` + entraTID + `
    authority: ` + authority + `
    app_id: ` + entraApp + `
    scopes: [access_as_user]
    clients:
      - azp: ` + entraAzpDesk + `
        client_id: ` + secretID + `
      - azp: ` + entraAzpOther + `
        client_id: ` + otherID + `
      - azp: ` + entraAzpDesk2 + `
        client_id: ` + secretID + `
      - azp: ` + entraAzpPub + `
        client_id: ` + secretID + `
        min_azpacr: 0
    rate_limit:
      per_second: 100
      burst: 100
entra_client_rate_limit:
  per_second: 1000
  burst: 1000
clients:
  - client_id: ` + secretID + `
    auth_method: client_secret_basic
    secret_file: ${CLIENT_SECRET}
  - client_id: ` + otherID + `
    auth_method: client_secret_basic
    secret_file: ${OTHER_SECRET}
users:
  - name: alice
    links:
      - identity_provider: contoso
        subject: ` + oidAlice + `
  - name: bob
    links:
      - identity_provider: contoso
        subject: ` + oidBob + `
  - name: dave
    links:
      - identity_provider: contoso
        subject: ` + oidStepUp + `
`
}

func setupEntra(t *testing.T, edit func(string) string) *entraEnv {
	t.Helper()
	fe := newFakeEntra(t)
	dir := t.TempDir()
	for name, b := range map[string][]byte{"secret": []byte(secret + "\n"), "other": []byte(otherSecret + "\n")} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("CLIENT_SECRET", filepath.Join(dir, "secret"))
	t.Setenv("OTHER_SECRET", filepath.Join(dir, "other"))
	yml := entraYAML(fe.srv.URL)
	if edit != nil {
		yml = edit(yml)
	}
	// dave may use graph too (for the step-up test).
	yml = strings.Replace(yml, "users: [alice, bob]", "users: [alice, bob, dave]", 1)
	log := &syncBuffer{}
	e := setupLog(t, yml, log)
	fe.gwURL = func() string { return e.srv.URL }
	return &entraEnv{env: e, entra: fe, log: log}
}

func exchange(subject string, kv ...string) url.Values {
	v := url.Values{
		"grant_type":         {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"subject_token":      {subject},
		"subject_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
	}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] == "" {
			v.Del(kv[i])
			continue
		}
		v.Set(kv[i], kv[i+1])
	}
	return v
}

func (e *entraEnv) post(user, pass string, f url.Values) (int, map[string]any, http.Header) {
	e.t.Helper()
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/token", strings.NewReader(f.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if user != "" {
		req.SetBasicAuth(url.QueryEscape(user), url.QueryEscape(pass))
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	var body map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&body)
	return resp.StatusCode, body, resp.Header
}

func TestEntraOBOSuccess(t *testing.T) {
	e := setupEntra(t, nil)
	subject := e.entra.mint(oidAlice, entraAzpDesk, nil)
	status, body, hdr := e.post(secretID, secret, exchange(subject, "resource", graph))
	if status != 200 {
		t.Fatalf("status %d %v", status, body)
	}
	if hdr.Get("Cache-Control") != "no-store" || body["token_type"] != "Bearer" ||
		body["issued_token_type"] != "urn:ietf:params:oauth:token-type:access_token" ||
		body["scope"] != "https://graph.microsoft.com/User.Read" || !strings.HasPrefix(body["access_token"].(string), "downstream-1-"+oidAlice) {
		t.Fatalf("response %v", body)
	}
	if _, ok := body["refresh_token"]; ok {
		t.Fatal("a refresh token was returned")
	}
	if exp := body["expires_in"].(float64); exp < 3500 || exp > 3600 {
		t.Fatalf("expires_in %v", exp)
	}
	// What Entra saw: the person's token as the assertion, the fixed scope,
	// the gateway's own assertion, no secret, no offline_access.
	got := e.entra.last()
	if got.Get("assertion") != subject || got.Get("scope") != "https://graph.microsoft.com/User.Read" {
		t.Fatalf("OBO request %v", got)
	}
	// The audience parameter names the target too.
	status, body, _ = e.post(secretID, secret, exchange(e.entra.mint(oidAlice, entraAzpDesk, nil), "audience", graph))
	if status != 200 {
		t.Fatalf("audience: %d %v", status, body)
	}
	// Logs: an audit line, Entra's request ids, never a token.
	logs := e.log.String()
	for _, want := range []string{"person alice via client " + secretID, "entra_oid=" + oidAlice, "entra_tid=" + entraTID,
		"entra_azp=" + entraAzpDesk, "target=" + graph, "downstream_request_id=", "req-1"} {
		if !strings.Contains(logs, want) {
			t.Errorf("log lacks %q:\n%s", want, logs)
		}
	}
	for _, secretish := range []string{subject, "downstream-1-", "REFRESH-TOKEN", strings.Split(subject, ".")[1]} {
		if strings.Contains(logs, secretish) {
			t.Fatalf("a token is in the log")
		}
	}
}

func TestEntraOBORefusals(t *testing.T) {
	e := setupEntra(t, nil)
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	good := func() string { return e.entra.mint(oidAlice, entraAzpDesk, nil) }
	v1 := func() string {
		return e.entra.mint(oidAlice, entraAzpDesk, map[string]any{"ver": "1.0", "iss": "https://sts.windows.net/" + entraTID + "/", "azp": nil, "appid": entraAzpDesk})
	}
	for _, tc := range []struct {
		name       string
		user, pass string
		form       url.Values
		status     int
		err        string
		desc       string
	}{
		{"no client authentication", "", "", exchange(good(), "resource", graph), 401, "invalid_client", ""},
		{"wrong client secret", secretID, secret + "x", exchange(good(), "resource", graph), 401, "invalid_client", ""},
		{"client_id only", "", "", exchange(good(), "resource", graph, "client_id", secretID), 401, "invalid_client", ""},
		{"app-only token (idtyp)", secretID, secret, exchange(e.entra.mint(oidAlice, entraAzpDesk, map[string]any{"idtyp": "app", "scp": nil, "roles": []string{"Read.All"}}), "resource", graph), 400, "invalid_grant", "app-only"},
		{"app-only token (roles, no scp)", secretID, secret, exchange(e.entra.mint(oidAlice, entraAzpDesk, map[string]any{"scp": nil, "roles": []string{"Read.All"}}), "resource", graph), 400, "invalid_grant", "app-only"},
		{"no scp", secretID, secret, exchange(e.entra.mint(oidAlice, entraAzpDesk, map[string]any{"scp": nil}), "resource", graph), 400, "invalid_grant", "scp"},
		{"oid equals sub", secretID, secret, exchange(e.entra.mint(oidAlice, entraAzpDesk, map[string]any{"sub": oidAlice}), "resource", graph), 400, "invalid_grant", "signed-in person"},
		{"scp without the gateway's scope", secretID, secret, exchange(e.entra.mint(oidAlice, entraAzpDesk, map[string]any{"scp": "User.Read"}), "resource", graph), 400, "invalid_grant", "delegated scope"},
		{"wrong aud", secretID, secret, exchange(e.entra.mint(oidAlice, entraAzpDesk, map[string]any{"aud": "00000003-0000-0000-c000-000000000000"}), "resource", graph), 400, "invalid_grant", "aud"},
		{"aud as app ID URI", secretID, secret, exchange(e.entra.mint(oidAlice, entraAzpDesk, map[string]any{"aud": "api://" + entraApp}), "resource", graph), 400, "invalid_grant", "aud"},
		{"wrong tenant (tid)", secretID, secret, exchange(e.entra.mint(oidAlice, entraAzpDesk, map[string]any{"tid": "99999999-2222-3333-4444-555555555555"}), "resource", graph), 400, "invalid_grant", "tid"},
		{"wrong issuer", secretID, secret, exchange(e.entra.mint(oidAlice, entraAzpDesk, map[string]any{"iss": "https://login.microsoftonline.com/" + entraTID + "/v2.0"}), "resource", graph), 400, "invalid_grant", "issuer"},
		{"v1.0 token", secretID, secret, exchange(v1(), "resource", graph), 400, "invalid_grant", "v1.0"},
		{"v1.0 claim on a v2.0 issuer", secretID, secret, exchange(e.entra.mint(oidAlice, entraAzpDesk, map[string]any{"ver": "1.0"}), "resource", graph), 400, "invalid_grant", "requestedAccessTokenVersion"},
		{"ID token type", secretID, secret, exchange(good(), "resource", graph, "subject_token_type", "urn:ietf:params:oauth:token-type:id_token"), 400, "invalid_request", "ID tokens"},
		{"ID token shape (nonce)", secretID, secret, exchange(e.entra.mint(oidAlice, entraAzpDesk, map[string]any{"nonce": "n"}), "resource", graph), 400, "invalid_grant", "ID tokens"},
		{"ID token shape (aud is the client)", secretID, secret, exchange(e.entra.mint(oidAlice, entraApp, nil), "resource", graph), 400, "invalid_grant", "azp"},
		{"expired", secretID, secret, exchange(e.entra.mint(oidAlice, entraAzpDesk, map[string]any{"exp": time.Now().Add(-time.Minute).Unix()}), "resource", graph), 400, "invalid_grant", "expired"},
		{"not yet valid", secretID, secret, exchange(e.entra.mint(oidAlice, entraAzpDesk, map[string]any{"nbf": time.Now().Add(time.Hour).Unix()}), "resource", graph), 400, "invalid_grant", "not yet valid"},
		{"unknown signing key", secretID, secret, exchange(e.entra.sign(map[string]any{"iss": e.entra.issuer(), "ver": "2.0"}, other), "resource", graph), 400, "invalid_grant", "signature"},
		{"actor_token", secretID, secret, exchange(good(), "resource", graph, "actor_token", "x", "actor_token_type", "urn:ietf:params:oauth:token-type:access_token"), 400, "invalid_request", "actor_token"},
		{"missing subject_token_type", secretID, secret, exchange(good(), "resource", graph, "subject_token_type", ""), 400, "invalid_request", ""},
		{"refresh token requested", secretID, secret, exchange(good(), "resource", graph, "requested_token_type", "urn:ietf:params:oauth:token-type:refresh_token"), 400, "invalid_request", ""},
		{"no target", secretID, secret, exchange(good()), 400, "invalid_target", ""},
		{"resource and audience differ", secretID, secret, exchange(good(), "resource", graph, "audience", contosoAPI), 400, "invalid_target", ""},
		{"client mismatch (azp bound to another client)", otherID, otherSecret, exchange(good(), "resource", graph), 400, "access_denied", "this person may not"},
		{"azp not bound to any client", secretID, secret, exchange(e.entra.mint(oidAlice, "dddddddd-0000-0000-0000-000000000004", nil), "resource", graph), 400, "access_denied", "this person may not"},
		{"unlinked person", secretID, secret, exchange(e.entra.mint(oidCarol, entraAzpDesk, nil), "resource", graph), 400, "access_denied", "this person may not"},
		{"target the person may not reach", secretID, secret, exchange(e.entra.mint(oidBob, entraAzpDesk, nil), "resource", contosoAPI), 400, "access_denied", "this person may not"},
		{"public client token on a confidential binding", secretID, secret, exchange(e.entra.mint(oidAlice, entraAzpDesk, map[string]any{"azpacr": "0"}), "resource", graph), 400, "access_denied", "this person may not"},
		{"no azpacr", secretID, secret, exchange(e.entra.mint(oidAlice, entraAzpDesk, map[string]any{"azpacr": nil}), "resource", graph), 400, "access_denied", "this person may not"},
		{"guest", secretID, secret, exchange(e.entra.mint(oidAlice, entraAzpDesk, map[string]any{"acct": 1}), "resource", graph), 400, "invalid_grant", "guest"},
		{"no acct", secretID, secret, exchange(e.entra.mint(oidAlice, entraAzpDesk, map[string]any{"acct": nil}), "resource", graph), 400, "invalid_grant", "acct"},
		{"lifetime over 24h", secretID, secret, exchange(e.entra.mint(oidAlice, entraAzpDesk, map[string]any{"exp": time.Now().Add(25 * time.Hour).Unix()}), "resource", graph), 400, "invalid_grant", "24 hours"},
		{"no iat", secretID, secret, exchange(e.entra.mint(oidAlice, entraAzpDesk, map[string]any{"iat": nil}), "resource", graph), 400, "invalid_grant", "iat"},
		{"target no policy governs", secretID, secret, exchange(good(), "resource", "https://elsewhere.example"), 400, "access_denied", "this person may not"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := e.entra.callCount()
			status, body, hdr := e.post(tc.user, tc.pass, tc.form)
			if status != tc.status || body["error"] != tc.err {
				t.Fatalf("got %d %v; want %d %s", status, body, tc.status, tc.err)
			}
			if d, _ := body["error_description"].(string); !strings.Contains(d, tc.desc) {
				t.Fatalf("description %q lacks %q", d, tc.desc)
			}
			if tc.user != "" && status == 401 && !strings.HasPrefix(hdr.Get("WWW-Authenticate"), "Basic") {
				t.Fatal("401 without a Basic challenge")
			}
			if e.entra.callCount() != before {
				t.Fatal("a refused request reached Entra")
			}
		})
	}
	// Every "this person may not" refusal reads the same.
	_, a, _ := e.post(otherID, otherSecret, exchange(good(), "resource", graph))
	_, b, _ := e.post(secretID, secret, exchange(e.entra.mint(oidCarol, entraAzpDesk, nil), "resource", graph))
	if a["error_description"] != b["error_description"] {
		t.Fatalf("%v vs %v", a, b)
	}
}

func TestEntraOBOClaimsChallenge(t *testing.T) {
	e := setupEntra(t, nil)
	before := e.entra.callCount()
	status, body, hdr := e.post(secretID, secret, exchange(e.entra.mint(oidStepUp, entraAzpDesk, nil), "resource", graph))
	if status != 401 || body["error"] != "insufficient_claims" {
		t.Fatalf("%d %v", status, body)
	}
	h := hdr.Get("WWW-Authenticate")
	want := `Bearer error="insufficient_claims", claims="` + base64.StdEncoding.EncodeToString([]byte(stepUpClaims)) + `"`
	if !strings.HasPrefix(h, want) || !strings.Contains(h, `authorization_uri="`+e.entra.srv.URL+"/"+entraTID+`/oauth2/v2.0/authorize"`) {
		t.Fatalf("WWW-Authenticate %q", h)
	}
	if e.entra.callCount() != before+1 {
		t.Fatal("the gateway retried")
	}
	if !strings.Contains(e.log.String(), "50079") || !strings.Contains(e.log.String(), "corr-1") {
		t.Fatalf("log lacks Entra's error code and correlation id:\n%s", e.log.String())
	}
}

func TestEntraOBOCacheScoping(t *testing.T) {
	e := setupEntra(t, nil)
	post := func(user, pass, subject, target string) string {
		t.Helper()
		status, body, _ := e.post(user, pass, exchange(subject, "resource", target))
		if status != 200 {
			t.Fatalf("%d %v", status, body)
		}
		return body["access_token"].(string)
	}
	// The same token presented again: cached.
	alice := e.entra.mint(oidAlice, entraAzpDesk, nil)
	a1 := post(secretID, secret, alice, graph)
	a2 := post(secretID, secret, alice, graph)
	if a1 != a2 || e.entra.callCount() != 1 {
		t.Fatalf("not cached: %d calls", e.entra.callCount())
	}
	// A new token of the same person, client and target: exchanged again, so
	// Entra evaluates Conditional Access for it.
	a3 := post(secretID, secret, e.entra.mint(oidAlice, entraAzpDesk, nil), graph)
	if a3 == a1 || e.entra.callCount() != 2 {
		t.Fatalf("a new token was served from the cache: %d calls", e.entra.callCount())
	}
	b := post(secretID, secret, e.entra.mint(oidBob, entraAzpDesk, nil), graph)        // another person
	c := post(otherID, otherSecret, e.entra.mint(oidAlice, entraAzpOther, nil), graph) // another client
	d := post(secretID, secret, alice, contosoAPI)                                     // another target, same token
	f := post(secretID, secret, e.entra.mint(oidAlice, entraAzpDesk2, nil), graph)     // another azp bound to the same client
	if e.entra.callCount() != 6 || b == a1 || c == a1 || d == a1 || f == a1 || b == c || c == d {
		t.Fatalf("cache crossed people, clients, apps or targets: %d calls", e.entra.callCount())
	}
	// A token good for less than the cache margin is not cached at all.
	short := e.entra.mint(oidBob, entraAzpDesk, map[string]any{"exp": time.Now().Add(time.Minute).Unix()})
	_ = post(secretID, secret, short, graph)
	n := e.entra.callCount()
	_ = post(secretID, secret, short, graph)
	if e.entra.callCount() != n+1 {
		t.Fatal("cached beyond the person's own token")
	}
}

// After a step-up (MFA), a later token without it must not reach the
// downstream token obtained with MFA: Entra must see it.
func TestEntraOBOCacheRespectsConditionalAccess(t *testing.T) {
	e := setupEntra(t, nil)
	mfa := e.entra.mint(oidAlice, entraAzpDesk, map[string]any{"amr": []string{"pwd", "mfa"}, "sid": "session-mfa"})
	s1, b1, _ := e.post(secretID, secret, exchange(mfa, "resource", graph))
	pwd := e.entra.mint(oidAlice, entraAzpDesk, map[string]any{"amr": []string{"pwd"}, "sid": "session-other-device"})
	s2, b2, _ := e.post(secretID, secret, exchange(pwd, "resource", graph))
	if s1 != 200 || s2 != 200 || b1["access_token"] == b2["access_token"] || e.entra.callCount() != 2 {
		t.Fatalf("%d %v / %d %v, %d calls", s1, b1, s2, b2, e.entra.callCount())
	}
	if e.entra.last().Get("assertion") != pwd {
		t.Fatal("Entra did not see the second token")
	}
}

// An Entra person can use the gateway's other backends for people; no
// on-behalf-of exchange is involved.
func TestEntraPersonJWTBackend(t *testing.T) {
	e := setupEntra(t, nil)
	status, body, _ := e.post(secretID, secret, exchange(e.entra.mint(oidAlice, entraAzpDesk, nil), "resource", docs))
	if status != 200 || body["scope"] != "docs:read" || body["issued_token_type"] != "urn:ietf:params:oauth:token-type:access_token" {
		t.Fatalf("%d %v", status, body)
	}
	if e.entra.callCount() != 0 {
		t.Fatal("the jwt backend called Entra")
	}
	resp, err := http.Get(e.srv.URL + "/jwks.json")
	if err != nil {
		t.Fatal(err)
	}
	jb, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	ks, _ := keys.NewStatic(jb)
	v := &protectedresource.Verifier{Issuer: gwIssuer, Audiences: []string{docs}, Keys: ks, AcceptPeople: true}
	c, err := v.Verify(context.Background(), body["access_token"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if c.Subject != "alice" || c.ClientID != secretID || c.Person == nil || c.Person.IdentityProvider != "contoso" ||
		c.Person.Subject != oidAlice || c.Person.Tenant != entraTID || c.Person.Issuer != e.entra.issuer() || c.Person.Policy != "people-docs" {
		t.Fatalf("claims %+v %+v", c, c.Person)
	}
	// people-docs allows only desk-agent.
	status, body, _ = e.post(otherID, otherSecret, exchange(e.entra.mint(oidAlice, entraAzpOther, nil), "resource", docs))
	if status != 400 || body["error"] != "access_denied" {
		t.Fatalf("%d %v", status, body)
	}
}

func TestEntraMetadata(t *testing.T) {
	grants := func(base string) []any {
		resp, err := http.Get(base + "/.well-known/oauth-authorization-server")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var m map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&m)
		g, _ := m["grant_types_supported"].([]any)
		return g
	}
	has := func(g []any) bool {
		for _, x := range g {
			if x == "urn:ietf:params:oauth:grant-type:token-exchange" {
				return true
			}
		}
		return false
	}
	e := setupEntra(t, nil)
	if !has(grants(e.srv.URL)) {
		t.Fatal("token exchange not advertised")
	}
	plain := setup(t, "")
	if has(grants(plain.srv.URL)) {
		t.Fatal("token exchange advertised without entra_people")
	}
	// And refused there.
	status, body, _ := plain.post(exchange("x", "resource", mcp))
	if status != 400 || body["error"] != "unsupported_grant_type" {
		t.Fatalf("%d %v", status, body)
	}
}

func TestEntraConfigErrors(t *testing.T) {
	fe := newFakeEntra(t)
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "secret"), []byte(secret), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "other"), []byte(otherSecret), 0o600)
	t.Setenv("CLIENT_SECRET", filepath.Join(dir, "secret"))
	t.Setenv("OTHER_SECRET", filepath.Join(dir, "other"))
	wip := t.TempDir()
	_ = os.WriteFile(filepath.Join(wip, "wip.jwks"), []byte(`{"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}`), 0o600)
	t.Setenv("WIP_JWKS", filepath.Join(wip, "wip.jwks"))
	base := "issuer: " + gwIssuer + "\ninsecure_dev: true\nsigning:\n  generate: true\nissuers:\n  - name: acme\n    issuer: " + wipIss +
		"\n    keys:\n      jwks_file: ${WIP_JWKS}\npolicies:\n  - name: triage\n    issuer: acme\n    match:\n      workspace: [w]\n    resources: [" + mcp + "]\n"
	y := entraYAML(fe.srv.URL)
	agentOnOBO := "  - name: agents-obo\n    issuer: acme\n    match:\n      workspace: [w]\n    resources: [https://x.example]\n    backend: obo\n    params:\n      entra_scope: https://graph.microsoft.com/User.Read\n"
	for name, tc := range map[string]struct{ yml, want string }{
		"offline_access in entra_scope":  {strings.Replace(y, "entra_scope: https://graph.microsoft.com/User.Read", "entra_scope: https://graph.microsoft.com/User.Read offline_access", 1), "offline_access"},
		"no entra_scope":                 {strings.Replace(y, "    params:\n      entra_scope: https://graph.microsoft.com/User.Read\n", "", 1), "must set params.entra_scope"},
		"agents on the OBO backend":      {agentOnOBO + y, "for people only"},
		"OBO backend for another app":    {strings.Replace(y, "      client_id: "+entraApp, "      client_id: eeeeeeee-0000-0000-0000-000000000005", 1), "must be those of entra_people"},
		"azp is the gateway's own app":   {strings.Replace(y, "azp: "+entraAzpOther, "azp: "+entraApp, 1), "not app_id"},
		"azp bound to an unknown client": {strings.Replace(y, "        client_id: "+otherID+"\n", "        client_id: nobody\n", 1), `client "nobody" is not in clients`},
		"tenant common":                  {strings.Replace(y, "    tenant_id: "+entraTID+"\n    authority", "    tenant_id: common\n    authority", 1), "tenant_id must be"},
		"name taken by an issuer":        {strings.Replace(strings.ReplaceAll(y, "contoso", "acme"), "api://acme-api", "api://contoso-api", 1), "unique across issuers"},
		"empty scopes":                   {strings.Replace(y, "scopes: [access_as_user]", "scopes: []", 1), "is empty"},
		"http authority off loopback":    {strings.Replace(y, "    authority: "+fe.srv.URL+"\n    app_id", "    authority: http://login.example.com\n    app_id", 1), "authority must be"},
		"entra_people without clients":   {strings.Replace(y, "clients:\n  - client_id: "+secretID+"\n    auth_method: client_secret_basic\n    secret_file: ${CLIENT_SECRET}\n  - client_id: "+otherID+"\n    auth_method: client_secret_basic\n    secret_file: ${OTHER_SECRET}\n", "", 1), "need clients"},
	} {
		t.Run(name, func(t *testing.T) {
			f, err := config.Parse([]byte(base + tc.yml))
			if err == nil {
				_, err = config.Build(context.Background(), f, slog.New(slog.NewTextHandler(io.Discard, nil)))
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v; want %q", err, tc.want)
			}
		})
	}
}

// Email links need trust_email on the entry and xms_edov: true in the token.
func TestEntraEmailLink(t *testing.T) {
	e := setupEntra(t, func(y string) string {
		y = strings.Replace(y, "users: [alice]\n      clients:", "users: [alice, erin]\n      clients:", 1)
		y = strings.Replace(y, "    scopes: [access_as_user]\n", "    scopes: [access_as_user]\n    trust_email: true\n", 1)
		return y + "  - name: erin\n    links:\n      - identity_provider: contoso\n        email: Erin@Contoso.example\n"
	})
	erin := "0e0e0e0e-0000-0000-0000-00000000e1e1"
	try := func(over map[string]any) (int, map[string]any) {
		s, b, _ := e.post(secretID, secret, exchange(e.entra.mint(erin, entraAzpDesk, over), "resource", docs))
		return s, b
	}
	if s, b := try(map[string]any{"email": "erin@contoso.example", "xms_edov": true}); s != 200 {
		t.Fatalf("%d %v", s, b)
	}
	for _, over := range []map[string]any{
		{"email": "erin@contoso.example"},
		{"email": "erin@contoso.example", "xms_edov": "true"},
		{"email": "erin@contoso.example", "xms_edov": false},
		{"preferred_username": "erin@contoso.example", "xms_edov": true},
	} {
		if s, b := try(over); s != 400 || b["error"] != "access_denied" {
			t.Fatalf("%v: %d %v", over, s, b)
		}
	}
}

func TestEntraEmailNeedsTrust(t *testing.T) {
	fe := newFakeEntra(t)
	_ = fe
	y := entraYAML(fe.srv.URL) + "  - name: erin\n    links:\n      - identity_provider: contoso\n        email: erin@contoso.example\n"
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "secret"), []byte(secret), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "other"), []byte(otherSecret), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "wip.jwks"), []byte(`{"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}`), 0o600)
	t.Setenv("CLIENT_SECRET", filepath.Join(dir, "secret"))
	t.Setenv("OTHER_SECRET", filepath.Join(dir, "other"))
	t.Setenv("WIP_JWKS", filepath.Join(dir, "wip.jwks"))
	f, err := config.Parse([]byte("issuer: " + gwIssuer + "\ninsecure_dev: true\nsigning:\n  generate: true\npolicies:" + y))
	if err == nil {
		_, err = config.Build(context.Background(), f, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}
	if err == nil || !strings.Contains(err.Error(), "does not set trust_email") {
		t.Fatalf("got %v", err)
	}
}

// A binding with min_azpacr: 0 accepts tokens public clients obtained.
func TestEntraPublicClientBinding(t *testing.T) {
	e := setupEntra(t, nil)
	status, body, _ := e.post(secretID, secret, exchange(e.entra.mint(oidAlice, entraAzpPub, map[string]any{"azpacr": "0"}), "resource", graph))
	if status != 200 {
		t.Fatalf("%d %v", status, body)
	}
}

// allow_guests admits guests, but never links them by email.
func TestEntraGuests(t *testing.T) {
	e := setupEntra(t, func(y string) string {
		y = strings.Replace(y, "users: [alice]\n      clients:", "users: [alice, erin]\n      clients:", 1)
		y = strings.Replace(y, "    scopes: [access_as_user]\n", "    scopes: [access_as_user]\n    trust_email: true\n    allow_guests: true\n", 1)
		return y + "  - name: erin\n    links:\n      - identity_provider: contoso\n        email: erin@contoso.example\n"
	})
	// A guest linked by oid is accepted.
	if s, b, _ := e.post(secretID, secret, exchange(e.entra.mint(oidAlice, entraAzpDesk, map[string]any{"acct": 1}), "resource", docs)); s != 200 {
		t.Fatalf("%d %v", s, b)
	}
	email := map[string]any{"email": "erin@contoso.example", "xms_edov": true}
	erin := "0e0e0e0e-0000-0000-0000-00000000e1e1"
	if s, b, _ := e.post(secretID, secret, exchange(e.entra.mint(erin, entraAzpDesk, email), "resource", docs)); s != 200 {
		t.Fatalf("member by email: %d %v", s, b)
	}
	for _, acct := range []any{1, nil} {
		over := map[string]any{"email": "erin@contoso.example", "xms_edov": true, "acct": acct}
		if s, b, _ := e.post(secretID, secret, exchange(e.entra.mint(erin, entraAzpDesk, over), "resource", docs)); s != 400 || b["error"] != "access_denied" {
			t.Fatalf("guest (acct %v) linked by email: %d %v", acct, s, b)
		}
	}
}

func TestEntraRateLimits(t *testing.T) {
	// Per client, before the token is verified.
	e := setupEntra(t, func(y string) string {
		return strings.Replace(y, "  per_second: 1000\n  burst: 1000\n", "  per_second: 0.001\n  burst: 2\n", 1)
	})
	for i, want := range []int{400, 400, 503} {
		if s, b, _ := e.post(secretID, secret, exchange("not-a-token", "resource", graph)); s != want {
			t.Fatalf("request %d: %d %v", i, s, b)
		}
	}
	// A throttled person does not spend the tenant's budget.
	e = setupEntra(t, func(y string) string {
		y = strings.Replace(y, "    rate_limit:\n      per_second: 100\n      burst: 100\n", "    rate_limit:\n      per_second: 0.001\n      burst: 1\n", 1)
		return y + "rate_limit:\n  per_second: 0.001\n  burst: 2\n"
	})
	alice := e.entra.mint(oidAlice, entraAzpDesk, nil)
	for i, want := range []int{200, 503, 503, 503, 503} {
		if s, b, _ := e.post(secretID, secret, exchange(alice, "resource", graph)); s != want {
			t.Fatalf("alice %d: %d %v", i, s, b)
		}
	}
	if s, b, _ := e.post(secretID, secret, exchange(e.entra.mint(oidBob, entraAzpDesk, nil), "resource", graph)); s != 200 {
		t.Fatalf("bob was throttled by alice: %d %v", s, b)
	}
}

// Two Entra applications bound to the same client, for the same person: two
// on-behalf-of exchanges, and the backend is told which application it is.
func TestEntraOBOTwoAppsOneClient(t *testing.T) {
	e := setupEntra(t, nil)
	var tokens []string
	for _, azp := range []string{entraAzpDesk, entraAzpDesk2} {
		s, b, _ := e.post(secretID, secret, exchange(e.entra.mint(oidAlice, azp, nil), "resource", graph))
		if s != 200 {
			t.Fatalf("%s: %d %v", azp, s, b)
		}
		tokens = append(tokens, b["access_token"].(string))
	}
	if e.entra.callCount() != 2 || tokens[0] == tokens[1] {
		t.Fatalf("%d calls", e.entra.callCount())
	}
	for _, azp := range []string{entraAzpDesk, entraAzpDesk2} {
		if !strings.Contains(e.log.String(), "entra_azp="+azp) {
			t.Fatalf("log lacks %s", azp)
		}
	}
}

// A client presenting another client's application's token learns nothing
// about the binding; the bound client is in the log only.
func TestEntraClientMismatchNoOracle(t *testing.T) {
	e := setupEntra(t, nil)
	for _, azp := range []string{entraAzpDesk, "dddddddd-0000-0000-0000-000000000004"} {
		req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/token", strings.NewReader(exchange(e.entra.mint(oidAlice, azp, nil), "resource", graph).Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth(otherID, otherSecret)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 400 || strings.Contains(string(raw), secretID) || strings.Contains(string(raw), "bound") ||
			!strings.Contains(string(raw), "this person may not obtain this token with this client") {
			t.Fatalf("%s: %d %s", azp, resp.StatusCode, raw)
		}
	}
	if !strings.Contains(e.log.String(), "bound_client="+secretID) {
		t.Fatalf("the bound client is not in the log:\n%s", e.log.String())
	}
}
