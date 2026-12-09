package e2e

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cB-Sigma/wag-gateway/mockissuer"
)

// TestCIMDClient: a client named by the URL of its metadata document, not
// registered, presents an ID-JAG with private_key_jwt using the document's
// keys.
func TestCIMDClient(t *testing.T) {
	var fetches atomic.Int32
	var doc atomic.Value // []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/agent.json" {
			http.NotFound(w, r)
			return
		}
		fetches.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "max-age=600")
		_, _ = w.Write(doc.Load().([]byte))
	}))
	defer srv.Close()
	clientID := srv.URL + "/agent.json"
	cl, err := mockissuer.New(clientID, nil)
	if err != nil {
		t.Fatal(err)
	}
	var jwks map[string]any
	_ = json.Unmarshal(cl.JWKS(), &jwks)
	b, _ := json.Marshal(map[string]any{"client_id": clientID, "client_name": "CIMD agent",
		"token_endpoint_auth_method": "private_key_jwt", "jwks": jwks,
		"grant_types": []string{"urn:ietf:params:oauth:grant-type:jwt-bearer"}})
	doc.Store(b)

	host := strings.Split(strings.TrimPrefix(srv.URL, "http://"), ":")[0]
	e := setupIDJAG(t, `
  - name: people-cimd
    identity_provider: corp
    match:
      users: [alice]
      clients: [`+clientID+`]
    resources: [`+docs+`]
    scopes:
      allowed: [docs:read]
      default: [docs:read]`, `
cimd:
  enabled: true
  allowed_hosts: [`+host+`]
  allow_loopback: true
`)

	// Metadata says so.
	resp, err := http.Get(e.srv.URL + "/.well-known/oauth-authorization-server")
	if err != nil {
		t.Fatal(err)
	}
	var md map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&md)
	resp.Body.Close()
	if md["client_id_metadata_document_supported"] != true {
		t.Fatalf("metadata %v", md)
	}

	post := func(sub string, ca string) (int, map[string]any) {
		f := form(e.idjag(sub, clientID, nil), "client_assertion_type",
			"urn:ietf:params:oauth:client-assertion-type:jwt-bearer", "client_assertion", ca)
		status, body, _ := e.postAs("", "", f)
		return status, body
	}
	ca, _ := cl.MintClientAssertion(clientID, gwIssuer, nil)
	if status, body := post("00u-alice", ca); status != 200 || body["scope"] != "docs:read" {
		t.Fatalf("CIMD client: %d %v", status, body)
	}
	// The client assertion is single use.
	if status, body := post("00u-alice", ca); status != 401 || body["error"] != "invalid_client" {
		t.Fatalf("replayed client assertion: %d %v", status, body)
	}
	// The document is cached.
	ca, _ = cl.MintClientAssertion(clientID, gwIssuer, nil)
	if status, body := post("00u-alice", ca); status != 200 || fetches.Load() != 1 {
		t.Fatalf("second request: %d %v, %d fetches", status, body, fetches.Load())
	}
	// Keys not in the document do not authenticate.
	other, _ := mockissuer.New(clientID, nil)
	ca, _ = other.MintClientAssertion(clientID, gwIssuer, nil)
	if status, body := post("00u-alice", ca); status != 401 {
		t.Fatalf("foreign key: %d %v", status, body)
	}
	// The policy still decides: bob may not use this client.
	ca, _ = cl.MintClientAssertion(clientID, gwIssuer, nil)
	if status, body := post("bob-sub", ca); status != 400 || body["error"] != "access_denied" {
		t.Fatalf("unlinked person: %d %v", status, body)
	}
	// A client_id outside allowed_hosts is not resolved.
	elsewhere := "https://elsewhere.example.net/agent.json"
	cl2, _ := mockissuer.New(elsewhere, nil)
	ca, _ = cl2.MintClientAssertion(elsewhere, gwIssuer, nil)
	f := form(e.idjag("00u-alice", elsewhere, nil), "client_assertion_type",
		"urn:ietf:params:oauth:client-assertion-type:jwt-bearer", "client_assertion", ca)
	if status, body, _ := e.postAs("", "", f); status != 401 || body["error"] != "invalid_client" {
		t.Fatalf("host not allowed: %d %v", status, body)
	}
}
