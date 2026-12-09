package e2e

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/cB-Sigma/wag-gateway/config"
	"github.com/cB-Sigma/wag-gateway/mockissuer"
)

// fakeKeycloak plays an upstream authorization server for the upstream
// backend: it issues a token only for a subject linked to one of its users
// and records each assertion's claims.
type fakeKeycloak struct {
	mu     sync.Mutex
	linked map[string]string // assertion sub -> local user
	seen   []map[string]any
	scopes []string
	// addScope, if set, is added to the response's scope, as Keycloak adds
	// the client's default client scopes.
	addScope string
}

func (k *fakeKeycloak) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	parts := strings.Split(r.PostForm.Get("assertion"), ".")
	var c map[string]any
	if len(parts) == 3 {
		p, _ := base64.RawURLEncoding.DecodeString(parts[1])
		_ = json.Unmarshal(p, &c)
	}
	k.mu.Lock()
	k.seen = append(k.seen, c)
	k.scopes = append(k.scopes, r.PostForm.Get("scope"))
	k.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	sub, _ := c["sub"].(string)
	user, ok := k.linked[sub]
	if !ok {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
		return
	}
	resp := map[string]any{"access_token": "kc-token-for-" + user, "token_type": "Bearer", "expires_in": 300}
	if k.addScope != "" {
		resp["scope"] = r.PostForm.Get("scope") + " " + k.addScope
	}
	_ = json.NewEncoder(w).Encode(resp)
}

const kcAPI = "https://kc-api.example.com"

func setupUpstreamPeople(t *testing.T, backendExtra ...string) (*idjagEnv, *fakeKeycloak) {
	t.Helper()
	kc := &fakeKeycloak{linked: map[string]string{"person@corp:alice": "alice"}}
	srv := httptest.NewServer(kc)
	t.Cleanup(srv.Close)
	e := setupIDJAG(t, `
  - name: people-kc
    identity_provider: corp
    match:
      users: [alice, bob]
      clients: [`+secretID+`]
    resources: [`+kcAPI+`]
    scopes:
      allowed: [docs:read]
      default: [docs:read]
    backend: kc
    token_ttl: 5m
    params:
      upstream_scope: docs:read
`, `backends:
  - name: default
    type: jwt
  - name: kc
    type: keycloak
    config:
      token_endpoint: `+srv.URL+`/realms/r/protocol/openid-connect/token
      client_id: wag-gateway
      client_auth: none
      scope: agents-default
      assertion:
        audience: https://kc.example.com/realms/r
`+strings.Join(backendExtra, ""))
	return e, kc
}

// A person's upstream assertion names the person (never an agent-shaped
// subject), records the client, and uses the policy's upstream_scope, never
// the backend's default scope.
func TestUpstreamPerson(t *testing.T) {
	e, kc := setupUpstreamPeople(t)
	status, body, _ := e.postAs(secretID, secret, form(e.idjag("00u-alice", secretID, map[string]any{"resource": kcAPI})))
	if status != 200 || body["access_token"] != "kc-token-for-alice" {
		t.Fatalf("status %d %v", status, body)
	}
	c := kc.seen[0]
	act, _ := c["act"].(map[string]any)
	if c["iss"] != gwIssuer || c["sub"] != "person@corp:alice" || c["subject_type"] != "person" || c["client_id"] != secretID ||
		act["sub"] != secretID || c["idjag_sub"] != "00u-alice" || c["idjag_user"] != "alice" || c["idjag_policy"] != "people-kc" ||
		c["scope"] != "docs:read" {
		t.Fatalf("assertion %v", c)
	}
	// The upstream returned no scope: the gateway reports exactly the scope
	// it sent.
	if kc.scopes[0] != "docs:read" || body["scope"] != "docs:read" {
		t.Fatalf("scope sent upstream %q, reported %v", kc.scopes[0], body["scope"])
	}
	if _, ok := c["wag_sub"]; ok {
		t.Fatalf("agent claims in a person's assertion: %v", c)
	}
}

// bob is linked at the gateway but not upstream: the upstream refuses him.
func TestUpstreamPersonNotLinkedUpstream(t *testing.T) {
	e, kc := setupUpstreamPeople(t)
	status, body, _ := e.postAs(secretID, secret, form(e.idjag("00u-bob", secretID,
		map[string]any{"resource": kcAPI, "email": "bob@example.com", "email_verified": true})))
	if status != 400 || body["error"] != "invalid_grant" || !strings.Contains(body["error_description"].(string), "refused the token request") {
		t.Fatalf("status %d %v", status, body)
	}
	if len(kc.seen) != 1 || kc.seen[0]["sub"] != "person@corp:bob" {
		t.Fatalf("upstream saw %v", kc.seen)
	}
}

// An agents' policy may cap the upstream scope with upstream_scope, within
// config.scope when that is set.
func TestUpstreamAgentScopeWithinConfigScope(t *testing.T) {
	kc := &fakeKeycloak{linked: map[string]string{"acme:" + sub: "agent1"}}
	srv := httptest.NewServer(kc)
	t.Cleanup(srv.Close)
	backends := `backends:
  - name: default
    type: jwt
  - name: kc
    type: keycloak
    config:
      token_endpoint: ` + srv.URL + `/token
      client_id: wag-gateway
      client_auth: none
      scope: tickets:read comments:write
`
	policy := func(up string) string {
		return `
  - name: kc-agents
    issuer: acme
    match:
      workspace: [wrkspc_1]
    resources: [` + kcAPI + `]
    scopes:
      allowed: [tickets:read, comments:write, other]
      default: [tickets:read, comments:write]
    backend: kc
    params:
      upstream_scope: ` + up + "\n" + backends
	}
	if err := tryBuild(t, policy("tickets:read other")); err == nil || !strings.Contains(err.Error(), "not in the backend's scope") {
		t.Fatalf("upstream_scope outside config.scope: %v", err)
	}
	e := setup(t, policy("tickets:read"))
	status, body, _ := e.post(form(e.grant(nil), "resource", kcAPI))
	if status != 200 || body["scope"] != "tickets:read" || kc.scopes[0] != "tickets:read" {
		t.Fatalf("%d %v (sent %v)", status, body, kc.scopes)
	}
	if kc.seen[0]["subject_type"] != "agent" {
		t.Fatalf("agent assertion %v", kc.seen[0])
	}
}

// tryBuild builds setup's configuration plus extra and returns the error.
func tryBuild(t *testing.T, extra string) error {
	t.Helper()
	wip, err := mockissuer.New(wipIss, nil)
	if err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(t.TempDir(), "wip.jwks")
	if err := os.WriteFile(f, wip.JWKS(), 0o600); err != nil {
		t.Fatal(err)
	}
	yml := "issuer: " + gwIssuer + "\ninsecure_dev: true\nsigning:\n  generate: true\nissuers:\n  - name: acme\n    issuer: " + wipIss +
		"\n    keys:\n      jwks_file: " + f + "\npolicies:" + extra
	cf, err := config.Parse([]byte(yml))
	if err != nil {
		return err
	}
	rt, err := config.Build(context.Background(), cf, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err == nil {
		rt.Close()
	}
	return err
}

// The upstream adds a default scope (as Keycloak does): refused unless the
// backend lists it in extra_scopes_allowed, then reported as returned.
func TestUpstreamPersonExtraScope(t *testing.T) {
	e, kc := setupUpstreamPeople(t)
	kc.addScope = "profile"
	status, body, _ := e.postAs(secretID, secret, form(e.idjag("00u-alice", secretID, map[string]any{"resource": kcAPI})))
	if status != 500 || body["error"] != "server_error" {
		t.Fatalf("extra scope without the option: %d %v", status, body)
	}
	e, kc = setupUpstreamPeople(t, "      extra_scopes_allowed: [profile]\n")
	kc.addScope = "profile"
	status, body, _ = e.postAs(secretID, secret, form(e.idjag("00u-alice", secretID, map[string]any{"resource": kcAPI})))
	if status != 200 || body["scope"] != "docs:read profile" || kc.scopes[0] != "docs:read" {
		t.Fatalf("with extra_scopes_allowed: %d %v (sent %v)", status, body, kc.scopes)
	}
}
