package e2e

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeKeycloak plays an upstream authorization server for the upstream
// backend: it issues a token only for a subject linked to one of its users
// and records each assertion's claims.
type fakeKeycloak struct {
	mu     sync.Mutex
	linked map[string]string // assertion sub -> local user
	seen   []map[string]any
	scopes []string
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
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "kc-token-for-" + user, "token_type": "Bearer", "expires_in": 300})
}

const kcAPI = "https://kc-api.example.com"

func setupUpstreamPeople(t *testing.T) (*idjagEnv, *fakeKeycloak) {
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
      upstream_scope: profile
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
`)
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
		c["scope"] != "profile" {
		t.Fatalf("assertion %v", c)
	}
	if kc.scopes[0] != "profile" {
		t.Fatalf("scope sent upstream %q", kc.scopes[0])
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
	if status != 400 || body["error"] != "invalid_grant" || !strings.Contains(body["error_description"].(string), "refused this person") {
		t.Fatalf("status %d %v", status, body)
	}
	if len(kc.seen) != 1 || kc.seen[0]["sub"] != "person@corp:bob" {
		t.Fatalf("upstream saw %v", kc.seen)
	}
}
