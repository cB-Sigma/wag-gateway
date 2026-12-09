package e2e

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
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
	var srv2URL atomic.Value
	var doc atomic.Value // []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		if r.URL.Path == "/public.json" {
			b, _ := json.Marshal(map[string]any{"client_id": srv2URL.Load().(string) + "/public.json", "token_endpoint_auth_method": "none",
				"grant_types": []string{"urn:ietf:params:oauth:grant-type:jwt-bearer"}})
			_, _ = w.Write(b)
			return
		}
		if r.URL.Path == "/flaky.json" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if r.URL.Path != "/agent.json" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "max-age=600")
		_, _ = w.Write(doc.Load().([]byte))
	}))
	defer srv.Close()
	srv2URL.Store(srv.URL)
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
  denied_clients: [`+srv.URL+`/revoked.json]
  rate_limit: {per_second: 1, burst: 12}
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
	// Nothing is fetched for an assertion that doesn't even claim to be the
	// client: anyone could otherwise make the gateway fetch arbitrary paths.
	before := fetches.Load()
	probe := srv.URL + "/probe.json"
	f0 := form(e.idjag("00u-alice", probe, nil), "client_id", probe, "client_assertion_type",
		"urn:ietf:params:oauth:client-assertion-type:jwt-bearer", "client_assertion", "a.b.c")
	if status, body, _ := e.postAs("", "", f0); status != 401 || fetches.Load() != before {
		t.Fatalf("unauthenticated probe: %d %v, %d fetches", status, body, fetches.Load()-before)
	}
	cimdPost := func(id string) (int, map[string]any, http.Header) {
		c, _ := mockissuer.New(id, nil)
		a, _ := c.MintClientAssertion(id, gwIssuer, nil)
		return e.postAs("", "", form(e.idjag("00u-alice", id, nil), "client_assertion_type",
			"urn:ietf:params:oauth:client-assertion-type:jwt-bearer", "client_assertion", a))
	}
	// A denied client is not resolved.
	before = fetches.Load()
	if status, body, _ := cimdPost(srv.URL + "/revoked.json"); status != 401 || fetches.Load() != before {
		t.Fatalf("denied client: %d %v", status, body)
	}
	// A missing document is a permanent refusal; a server error is a 503 to
	// retry later.
	if status, body, _ := cimdPost(srv.URL + "/missing.json"); status != 401 || body["error"] != "invalid_client" {
		t.Fatalf("missing document: %d %v", status, body)
	}
	if status, body, h := cimdPost(srv.URL + "/flaky.json"); status != 503 || body["error"] != "invalid_client" ||
		h.Get("Retry-After") == "" || strings.Contains(body["error_description"].(string), "must correct") {
		t.Fatalf("document server error: %d %v %v", status, body, h)
	}
	// A public ("none") document client cannot present an ID-JAG.
	if status, body, _ := cimdPost(srv.URL + "/public.json"); status != 401 || body["error"] != "invalid_client" {
		t.Fatalf("public client: %d %v", status, body)
	}
	// Forged claims (unsigned) naming a cached client fetch nothing and spend
	// no rate limit.
	forged := "eyJhbGciOiJub25lIn0." + base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"`+clientID+`","sub":"`+clientID+`","jti":"x"}`)) + ".x"
	before = fetches.Load()
	for range 30 {
		f := form(e.idjag("00u-alice", clientID, nil), "client_assertion_type",
			"urn:ietf:params:oauth:client-assertion-type:jwt-bearer", "client_assertion", forged)
		if status, _, _ := e.postAs("", "", f); status != 401 {
			t.Fatalf("forged assertion: %d", status)
		}
	}
	if fetches.Load() != before {
		t.Fatalf("forged assertions for a cached client fetched %d times", fetches.Load()-before)
	}
	// A flood of random client_ids with properly signed client assertions but
	// ID-JAGs the identity provider did not sign fetches nothing: the grant
	// is verified before any document is.
	fakeIDP, _ := mockissuer.New(idpIss, nil)
	before = fetches.Load()
	for i := range 30 {
		id := fmt.Sprintf("%s/flood-%d.json", srv.URL, i)
		c, _ := mockissuer.New(id, nil)
		a, _ := c.MintClientAssertion(id, gwIssuer, nil)
		g, _ := fakeIDP.MintIDJAG("00u-alice", gwIssuer, id, nil)
		f := form(g, "client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", "client_assertion", a)
		if status, body, _ := e.postAs("", "", f); status != 401 || body["error"] != "invalid_client" ||
			body["error_description"] != "client authentication failed (the client must correct the request)" {
			t.Fatalf("forged ID-JAG: %d %v", status, body)
		}
	}
	if fetches.Load() != before {
		t.Fatalf("forged ID-JAGs caused %d fetches", fetches.Load()-before)
	}
	// Before client authentication nothing is said about the grant: an
	// unknown issuer and a key the identity provider doesn't have look the same as for a client that
	// isn't a document client at all.
	unknown, _ := mockissuer.New("https://unknown-idp.example.org", nil)
	refusal := func(idp *mockissuer.Issuer, id string) string {
		c, _ := mockissuer.New(id, nil)
		a, _ := c.MintClientAssertion(id, gwIssuer, nil)
		g, _ := idp.MintIDJAG("00u-alice", gwIssuer, id, nil)
		status, body, h := e.postAs("", "", form(g, "client_id", id, "client_assertion_type",
			"urn:ietf:params:oauth:client-assertion-type:jwt-bearer", "client_assertion", a))
		return fmt.Sprint(status, body, h.Get("Retry-After"), h.Get("WWW-Authenticate"))
	}
	if a, b, c := refusal(unknown, srv.URL+"/x.json"), refusal(fakeIDP, srv.URL+"/y.json"), refusal(fakeIDP, "https://elsewhere.example.net/z.json"); a != b || b != c {
		t.Fatalf("precheck refusals differ:\n%s\n%s\n%s", a, b, c)
	}
	// A real grant with a forged client assertion is refused and not spent:
	// the same grant then works with real client authentication.
	g := e.idjag("00u-alice", clientID, nil)
	thief, _ := mockissuer.New(clientID, nil)
	a, _ := thief.MintClientAssertion(clientID, gwIssuer, nil)
	f1 := form(g, "client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", "client_assertion", a)
	if status, body, _ := e.postAs("", "", f1); status != 401 {
		t.Fatalf("forged client assertion: %d %v", status, body)
	}
	a, _ = cl.MintClientAssertion(clientID, gwIssuer, nil)
	f1.Set("client_assertion", a)
	if status, body, _ := e.postAs("", "", f1); status != 200 {
		t.Fatalf("the grant was spent by a refused request: %d %v", status, body)
	}
	// New fetches are rate-limited per host (1/s, burst 12): new client_ids
	// soon get 503 without a fetch ...
	limited := false
	for i := range 20 {
		status, body, _ := cimdPost(fmt.Sprintf("%s/new-%d.json", srv.URL, i))
		if status == 503 && body["error"] == "invalid_client" {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("no rate limit on fetches")
	}
	// ... while the cached client still works.
	ca, _ = cl.MintClientAssertion(clientID, gwIssuer, nil)
	if status, body := post("00u-alice", ca); status != 200 {
		t.Fatalf("cached client while the fetch limit is spent: %d %v", status, body)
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
