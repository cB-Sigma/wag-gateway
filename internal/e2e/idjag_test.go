package e2e

import (
	"context"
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

	"github.com/cB-Sigma/wag-gateway/config"
	"github.com/cB-Sigma/wag-gateway/mockissuer"
	"github.com/cB-Sigma/wag-gateway/people"
	"github.com/cB-Sigma/wag-gateway/protectedresource"
	"github.com/cB-Sigma/wag-gateway/wag/keys"
)

const (
	idpIss    = "https://idp.example.com"
	secretID  = "desk-agent"
	secret    = "s3cr3t-s3cr3t-s3cr3t-s3cr3t-s3cr3t-0123"
	keyClient = "https://client.example.com"
	docs      = "https://docs.example.com/mcp"
)

type idjagEnv struct {
	*env
	idp    *mockissuer.Issuer
	client *mockissuer.Issuer // private_key_jwt client keys
}

func idjagYAML(extra string) string {
	// Appended to setup's policies list: person policies first, then the
	// top-level ID-JAG sections.
	return extra + `
  - name: people-docs
    identity_provider: corp
    match:
      users: [alice, bob]
      clients: [` + secretID + `, ` + keyClient + `]
    resources: [` + docs + `]
    scopes:
      allowed: [docs:read]
      default: [docs:read]
      mode: subset
identity_providers:
  - name: corp
    issuer: ` + idpIss + `
    keys:
      jwks_file: ${IDP_JWKS}
    algorithms: [ES256]
    trust_email: true
    scopes: [docs:read, docs:write]
    default_resource: ` + docs + `
clients:
  - client_id: ` + secretID + `
    auth_method: client_secret_basic
    secret_file: ${CLIENT_SECRET}
  - client_id: ` + keyClient + `
    auth_method: private_key_jwt
    keys:
      jwks_file: ${CLIENT_JWKS}
users:
  - name: alice
    links:
      - identity_provider: corp
        subject: 00u-alice
  - name: bob
    links:
      - identity_provider: corp
        email: Bob@Example.com
`
}

func setupIDJAG(t *testing.T, extra string, tail ...string) *idjagEnv {
	t.Helper()
	return setupIDJAGYAML(t, idjagYAML(extra)+strings.Join(tail, ""))
}

// setupIDJAGYAML is setupIDJAG with the whole appended YAML given.
func setupIDJAGYAML(t *testing.T, yml string) *idjagEnv {
	t.Helper()
	return setupIDJAGLog(t, yml, io.Discard)
}

// setupIDJAGLog is setupIDJAGYAML with the gateway's log written to w.
func setupIDJAGLog(t *testing.T, yml string, w io.Writer) *idjagEnv {
	t.Helper()
	idp, err := mockissuer.New(idpIss, nil)
	if err != nil {
		t.Fatal(err)
	}
	cl, err := mockissuer.New(keyClient, nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for name, b := range map[string][]byte{"idp.jwks": idp.JWKS(), "client.jwks": cl.JWKS(), "secret": []byte(secret + "\n")} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("IDP_JWKS", filepath.Join(dir, "idp.jwks"))
	t.Setenv("CLIENT_JWKS", filepath.Join(dir, "client.jwks"))
	t.Setenv("CLIENT_SECRET", filepath.Join(dir, "secret"))
	return &idjagEnv{env: setupLog(t, yml, w), idp: idp, client: cl}
}

func (e *idjagEnv) idjag(sub, client string, overrides map[string]any) string {
	e.t.Helper()
	tok, err := e.idp.MintIDJAG(sub, gwIssuer, client, overrides)
	if err != nil {
		e.t.Fatal(err)
	}
	return tok
}

// postAs sends a token request with HTTP Basic client authentication
// (user empty: none).
func (e *idjagEnv) postAs(user, pass string, f url.Values) (int, map[string]any, http.Header) {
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

func (e *idjagEnv) verifier(acceptPeople bool) *protectedresource.Verifier {
	e.t.Helper()
	resp, err := http.Get(e.srv.URL + "/jwks.json")
	if err != nil {
		e.t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	ks, err := keys.NewStatic(b)
	if err != nil {
		e.t.Fatal(err)
	}
	return &protectedresource.Verifier{Issuer: gwIssuer, Audiences: []string{docs}, Keys: ks, AcceptPeople: acceptPeople}
}

func TestIDJAGSecretClient(t *testing.T) {
	e := setupIDJAG(t, "")
	grant := e.idjag("00u-alice", secretID, map[string]any{"scope": "docs:read docs:write", "resource": docs})
	status, body, _ := e.postAs(secretID, secret, form(grant))
	if status != 200 {
		t.Fatalf("status %d %v", status, body)
	}
	if body["scope"] != "docs:read" { // subset of the policy
		t.Fatalf("scope %v", body["scope"])
	}
	tok := body["access_token"].(string)
	if _, err := e.verifier(false).Verify(context.Background(), tok); err == nil {
		t.Fatal("a resource server for agents accepted a person's token")
	}
	c, err := e.verifier(true).Verify(context.Background(), tok)
	if err != nil {
		t.Fatal(err)
	}
	if c.Subject != "alice" || c.ClientID != secretID || c.Act == nil || c.Act.Subject != secretID || c.WAG != nil ||
		c.Person == nil || c.Person.IdentityProvider != "corp" || c.Person.Subject != "00u-alice" || c.Person.Policy != "people-docs" {
		t.Fatalf("claims %+v %+v", c, c.Person)
	}
	// The same grant again is a replay.
	status, body, _ = e.postAs(secretID, secret, form(grant))
	if status != 400 || body["error"] != "invalid_grant" {
		t.Fatalf("replay: %d %v", status, body)
	}
}

func TestIDJAGKeyClient(t *testing.T) {
	e := setupIDJAG(t, "")
	ca, err := e.client.MintClientAssertion(keyClient, gwIssuer, nil)
	if err != nil {
		t.Fatal(err)
	}
	f := form(e.idjag("00u-alice", keyClient, nil),
		"client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", "client_assertion", ca)
	status, body, _ := e.postAs("", "", f)
	if status != 200 || body["scope"] != "docs:read" {
		t.Fatalf("status %d %v", status, body)
	}
	// The client assertion is single-use.
	f.Set("assertion", e.idjag("00u-alice", keyClient, nil))
	status, body, _ = e.postAs("", "", f)
	if status != 401 || body["error"] != "invalid_client" {
		t.Fatalf("replayed client assertion: %d %v", status, body)
	}
	// An ID-JAG is not a client assertion.
	g := e.idjag("00u-alice", keyClient, nil)
	f = form(g, "client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", "client_assertion", g)
	if status, body, _ = e.postAs("", "", f); status != 401 {
		t.Fatalf("ID-JAG as client assertion: %d %v", status, body)
	}
	// rfc7523bis: the issuer alone, as a string or a one-member array; never
	// the token endpoint.
	ca, _ = e.client.MintClientAssertion(keyClient, "", map[string]any{"aud": []string{gwIssuer}})
	f = form(e.idjag("00u-alice", keyClient, nil), "client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", "client_assertion", ca)
	if status, body, _ = e.postAs("", "", f); status != 200 {
		t.Fatalf("one-member array audience: %d %v", status, body)
	}
	ca, _ = e.client.MintClientAssertion(keyClient, gwIssuer+"/token", nil)
	f = form(e.idjag("00u-alice", keyClient, nil), "client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", "client_assertion", ca)
	if status, body, _ = e.postAs("", "", f); status != 401 {
		t.Fatalf("token endpoint audience: %d %v", status, body)
	}
	// A client assertion for another audience.
	ca, _ = e.client.MintClientAssertion(keyClient, "https://other.example.com", nil)
	f = form(e.idjag("00u-alice", keyClient, nil), "client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", "client_assertion", ca)
	if status, body, _ = e.postAs("", "", f); status != 401 {
		t.Fatalf("foreign audience: %d %v", status, body)
	}
}

func TestIDJAGRefusals(t *testing.T) {
	e := setupIDJAG(t, "")
	for _, tc := range []struct {
		name       string
		user, pass string
		grant      string
		extra      []string
		status     int
		err        string
	}{
		{"no client authentication", "", "", e.idjag("00u-alice", secretID, nil), nil, 401, "invalid_client"},
		{"wrong secret", secretID, secret + "x", e.idjag("00u-alice", secretID, nil), nil, 401, "invalid_client"},
		{"unknown client", "nobody", secret, e.idjag("00u-alice", "nobody", nil), nil, 401, "invalid_client"},
		{"grant for another client", secretID, secret, e.idjag("00u-alice", keyClient, nil), nil, 400, "invalid_grant"},
		{"client_id parameter differs", secretID, secret, e.idjag("00u-alice", secretID, nil), []string{"client_id", keyClient}, 401, "invalid_client"},
		{"client_id only (public client)", "", "", e.idjag("00u-alice", secretID, nil), []string{"client_id", secretID}, 401, "invalid_client"},
		{"client_secret_post", "", "", e.idjag("00u-alice", secretID, nil), []string{"client_id", secretID, "client_secret", secret}, 401, "invalid_client"},
		{"unlinked person", secretID, secret, e.idjag("00u-mallory", secretID, nil), nil, 400, "access_denied"},
		{"email not verified", secretID, secret, e.idjag("00u-bob", secretID, map[string]any{"email": "bob@example.com"}), nil, 400, "access_denied"},
		{"scope beyond the grant", secretID, secret, e.idjag("00u-alice", secretID, map[string]any{"scope": "docs:read"}), []string{"scope", "docs:write"}, 400, "invalid_scope"},
		{"resource not governed", secretID, secret, e.idjag("00u-alice", secretID, nil), []string{"resource", mcp}, 400, "invalid_grant"},
		{"actor_token", secretID, secret, e.idjag("00u-alice", secretID, nil), []string{"actor_token", "x"}, 400, "invalid_request"},
		{"tenant claim on a single-tenant provider", secretID, secret, e.idjag("00u-alice", secretID, map[string]any{"tenant": "t1"}), nil, 400, "invalid_grant"},
		{"WAG typ from the identity provider", secretID, secret, func() string {
			tok, _ := e.idp.Mint("00u-alice", gwIssuer, nil)
			return tok
		}(), nil, 400, "invalid_grant"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, body, hdr := e.postAs(tc.user, tc.pass, form(tc.grant, tc.extra...))
			if status != tc.status || body["error"] != tc.err {
				t.Fatalf("got %d %v; want %d %s", status, body, tc.status, tc.err)
			}
			if tc.user != "" && status == 401 && !strings.HasPrefix(hdr.Get("WWW-Authenticate"), "Basic") {
				t.Fatalf("401 without a Basic challenge")
			}
		})
	}
}

// A client must not learn whether a person is linked from the refusals.
func TestIDJAGRefusalsHideLinking(t *testing.T) {
	e := setupIDJAG(t, "")
	unlinked := func(extra ...string) map[string]any {
		_, b, _ := e.postAs(secretID, secret, form(e.idjag("00u-nobody", secretID, map[string]any{"scope": "docs:read docs:write"}), extra...))
		return b
	}
	linked := func(extra ...string) map[string]any {
		_, b, _ := e.postAs(secretID, secret, form(e.idjag("00u-alice", secretID, map[string]any{"scope": "docs:read docs:write"}), extra...))
		return b
	}
	// docs:write is in the grant and the provider's scopes, not the policy's.
	a, b := linked("scope", "docs:write"), unlinked("scope", "docs:write")
	if a["error"] != "access_denied" || a["error"] != b["error"] || a["error_description"] != b["error_description"] {
		t.Fatalf("linked %v vs unlinked %v", a, b)
	}
}

func TestIDJAGEmailLink(t *testing.T) {
	e := setupIDJAG(t, "")
	g := e.idjag("00u-bob", secretID, map[string]any{"email": "bob@example.COM", "email_verified": true})
	status, body, _ := e.postAs(secretID, secret, form(g))
	if status != 200 {
		t.Fatalf("status %d %v", status, body)
	}
	c, err := e.verifier(true).Verify(context.Background(), body["access_token"].(string))
	if err != nil || c.Subject != "bob" {
		t.Fatalf("%v %+v", err, c)
	}
	// The token records which email link was used, as an id, never the address.
	if c.Person.EmailLink != people.EmailLinkID("corp", "BOB@example.com") || strings.Contains(body["access_token"].(string), "example.com") {
		t.Fatalf("email link %q", c.Person.EmailLink)
	}
	// A person linked by subject has none.
	_, b2, _ := e.postAs(secretID, secret, form(e.idjag("00u-alice", secretID, nil)))
	c2, err := e.verifier(true).Verify(context.Background(), b2["access_token"].(string))
	if err != nil || c2.Person.EmailLink != "" {
		t.Fatalf("%v %+v", err, c2.Person)
	}
}

func TestIDJAGPolicyClients(t *testing.T) {
	e := setupIDJAG(t, `
  - name: only-key-client
    identity_provider: corp
    match:
      all_users: true
      clients: [`+keyClient+`]
    resources: [`+mcp+`]
    scopes:
      allowed: [docs:read]
      default: [docs:read]
`)
	// alice's secret client may not reach mcp: only the key client may.
	status, body, _ := e.postAs(secretID, secret, form(e.idjag("00u-alice", secretID, map[string]any{"resource": mcp})))
	if status != 400 || body["error"] != "access_denied" {
		t.Fatalf("%d %v", status, body)
	}
	// Every "this person may not" refusal reads the same.
	_, unlinked, _ := e.postAs(secretID, secret, form(e.idjag("00u-nobody", secretID, nil)))
	if unlinked["error_description"] != body["error_description"] {
		t.Fatalf("refusals differ: %q vs %q", unlinked["error_description"], body["error_description"])
	}
}

func TestIDJAGAndWAGTogether(t *testing.T) {
	e := setupIDJAG(t, "")
	status, body, _ := e.post(form(e.grant(nil), "resource", mcp))
	if status != 200 {
		t.Fatalf("WAG: %d %v", status, body)
	}
	resp, err := http.Get(e.srv.URL + "/.well-known/oauth-authorization-server")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var md map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&md)
	b, _ := json.Marshal(md)
	for _, want := range []string{"grant-profile:wag", "grant-profile:id-jag", `"none"`, "client_secret_basic", "private_key_jwt",
		"token_endpoint_auth_signing_alg_values_supported"} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("metadata lacks %s: %s", want, b)
		}
	}
	if strings.Contains(string(b), idpIss) {
		t.Fatal("metadata lists a trusted identity provider")
	}
}

func TestIDJAGConfigErrors(t *testing.T) {
	idp, _ := mockissuer.New(idpIss, nil)
	cl, _ := mockissuer.New(keyClient, nil)
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "idp.jwks"), idp.JWKS(), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "client.jwks"), cl.JWKS(), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "secret"), []byte(secret), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "short"), []byte("short"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "wip.jwks"), idp.JWKS(), 0o600)
	t.Setenv("IDP_JWKS", filepath.Join(dir, "idp.jwks"))
	t.Setenv("CLIENT_JWKS", filepath.Join(dir, "client.jwks"))
	t.Setenv("CLIENT_SECRET", filepath.Join(dir, "secret"))
	t.Setenv("WIP_JWKS", filepath.Join(dir, "wip.jwks"))
	base := "issuer: " + gwIssuer + "\ninsecure_dev: true\nsigning:\n  generate: true\nissuers:\n  - name: acme\n    issuer: " + wipIss +
		"\n    keys:\n      jwks_file: ${WIP_JWKS}\npolicies:\n  - name: triage\n    issuer: acme\n    match:\n      workspace: [w]\n    resources: [" + mcp + "]\n"
	for name, tc := range map[string]struct{ yml, want string }{
		"unknown user in policy":                                 {strings.Replace(idjagYAML(""), "users: [alice, bob]", "users: [alice, carol]", 1), `user "carol" is not in users`},
		"identity provider named like an issuer":                 {strings.Replace(idjagYAML(""), "name: corp", "name: acme", 1), "unique across issuers"},
		"short secret":                                           {strings.Replace(idjagYAML(""), "${CLIENT_SECRET}", filepath.Join(dir, "short"), 1), "at least 32"},
		"agent matcher in a person policy":                       {strings.Replace(idjagYAML(""), "users: [alice, bob]", "users: [alice]\n      workspace: [w]", 1), "not agent matchers"},
		"original-subject jwt backend":                           {idjagYAML("") + "backends:\n  - name: default\n    type: jwt\n    config:\n      subject: original\n", "cannot tell users from agents"},
		"email link without trust_email":                         {strings.Replace(idjagYAML(""), "trust_email: true", "trust_email: false", 1), "does not set trust_email"},
		"no clients":                                             {"\nidentity_providers:\n  - name: corp\n    issuer: " + idpIss + "\n    keys:\n      jwks_file: ${IDP_JWKS}\n", "need clients"},
		"same issuer as a WAG issuer":                            {strings.Replace(idjagYAML(""), "issuer: "+idpIss, "issuer: "+wipIss, 1), "either a workload identity provider or"},
		"client id reserved for agents":                          {strings.Replace(idjagYAML(""), "client_id: "+secretID, "client_id: wag:acme", 1), "reserved"},
		"client id is an issuer":                                 {strings.Replace(idjagYAML(""), "client_id: "+keyClient, "client_id: "+idpIss, 1), "is the issuer of"},
		"null clients on a provider":                             {strings.Replace(idjagYAML(""), "trust_email: true", "trust_email: true\n    clients:", 1), "is empty"},
		"policy scope outside provider":                          {strings.Replace(idjagYAML(""), "allowed: [docs:read]\n      default: [docs:read]\n      mode: subset", "allowed: [docs:read, docs:admin]\n      default: [docs:read]\n      mode: subset", 1), "not in identity provider"},
		"client assertion lifetime cap":                          {idjagYAML("") + "id_jag:\n  max_client_assertion_lifetime: 24h\n", "at most"},
		"vault policy for people without vault_role":             {strings.Replace(idjagYAML(""), "    resources: ["+docs+"]\n", "    resources: ["+docs+"]\n    backend: vault\n", 1) + "backends:\n  - name: default\n    type: jwt\n  - name: vault\n    type: vault\n    config:\n      address: https://vault.example.com:8200\n      mode: token\n      auth:\n        method: jwt\n        mount: jwt\n        role: wag-agents\n        audience: vault\n", "must set params.vault_role"},
		"gcp policy for people without its service account":      {strings.Replace(idjagYAML(""), "    resources: ["+docs+"]\n", "    resources: ["+docs+"]\n    backend: gcp\n", 1) + gcpBackends(false), "must set params.gcp_person_service_account"},
		"gcp policy for people with the agents' service account": {strings.Replace(idjagYAML(""), "    resources: ["+docs+"]\n", "    resources: ["+docs+"]\n    backend: gcp\n    params:\n      gcp_service_account: other@proj-1.iam.gserviceaccount.com\n", 1) + gcpBackends(false), "must set params.gcp_person_service_account"},
		"gcp federated policy for people without opt-in":         {strings.Replace(idjagYAML(""), "    resources: ["+docs+"]\n", "    resources: ["+docs+"]\n    backend: gcp\n", 1) + gcpBackends(true), "must set params.gcp_person_federated_token"},
		"gcp person service account on an agent policy":          {idjagYAML("  - name: agents-gcp\n    issuer: acme\n    match:\n      workspace: [w]\n    resources: [https://gcp.example.com]\n    backend: gcp\n    params:\n      gcp_person_service_account: docs-reader@proj-1.iam.gserviceaccount.com\n") + gcpBackends(false), "params.gcp_person_service_account is for policies for people"},
		"gcp people federated and impersonating in one pool": {strings.Replace(idjagYAML(""), "    resources: ["+docs+"]\n", "    resources: ["+docs+"]\n    backend: gcp\n    params:\n      gcp_person_federated_token: \"true\"\n", 1) + gcpBackends(true) +
			"  - name: gcp-imp\n    type: gcp\n    config:\n      workload_identity_provider: projects/1/locations/global/workloadIdentityPools/people/providers/other\n      service_account: agents@proj-1.iam.gserviceaccount.com\n", "both return federated tokens and impersonate"},
		"gcp pool shared by agents and people":               {strings.Replace(idjagYAML("  - name: agents-gcp\n    issuer: acme\n    match:\n      workspace: [w]\n    resources: [https://gcp.example.com]\n    backend: gcp\n"), "    resources: ["+docs+"]\n", "    resources: ["+docs+"]\n    backend: gcp\n    params:\n      gcp_person_service_account: docs-reader@proj-1.iam.gserviceaccount.com\n", 1) + gcpBackends(false), "serves policies for agents and for people"},
		"gcp pool shared across backends":                    {strings.Replace(idjagYAML(strings.Replace("  - name: agents-gcp\n    issuer: acme\n    match:\n      workspace: [w]\n    resources: [https://gcp.example.com]\n    backend: gcp\n", "backend: gcp", "backend: gcp-agents", 1)), "    resources: ["+docs+"]\n", "    resources: ["+docs+"]\n    backend: gcp\n    params:\n      gcp_person_service_account: docs-reader@proj-1.iam.gserviceaccount.com\n", 1) + gcpBackends(false) + "      shared_with_agents: true\n  - name: gcp-agents\n    type: gcp\n    config:\n      workload_identity_provider: projects/1/locations/global/workloadIdentityPools/people/providers/agents\n      service_account: robots@proj-1.iam.gserviceaccount.com\n", "set shared_with_agents: true on every gcp backend"},
		"gcp person service account is the backend's":        {strings.Replace(idjagYAML(""), "    resources: ["+docs+"]\n", "    resources: ["+docs+"]\n    backend: gcp\n    params:\n      gcp_person_service_account: AGENTS@proj-1.iam.gserviceaccount.com\n", 1) + gcpBackends(false), "people need a service account of their own"},
		"gcp person service account is an agent policy's":    {strings.Replace(idjagYAML(strings.Replace("  - name: agents-gcp\n    issuer: acme\n    match:\n      workspace: [w]\n    resources: [https://gcp.example.com]\n    backend: gcp\n", "backend: gcp\n", "backend: gcp-agents\n    params:\n      gcp_service_account: robots@proj-1.iam.gserviceaccount.com\n", 1)), "    resources: ["+docs+"]\n", "    resources: ["+docs+"]\n    backend: gcp\n    params:\n      gcp_person_service_account: robots@proj-1.iam.gserviceaccount.com\n", 1) + gcpBackends(false) + "  - name: gcp-agents\n    type: gcp\n    config:\n      workload_identity_provider: projects/1/locations/global/workloadIdentityPools/agents/providers/wag-gateway\n", "people need a service account of their own"},
		"gcp person subject too long":                        {strings.ReplaceAll(strings.ReplaceAll(strings.Replace(idjagYAML(""), "    resources: ["+docs+"]\n", "    resources: ["+docs+"]\n    backend: gcp\n    params:\n      gcp_person_service_account: docs-reader@proj-1.iam.gserviceaccount.com\n", 1), "corp", strings.Repeat("c", 64)), "alice", strings.Repeat("a", 60)) + gcpBackends(false), "beyond google.subject's 127"},
		"gcp person subject too long, all users":             {strings.Replace(strings.ReplaceAll(strings.ReplaceAll(strings.Replace(idjagYAML(""), "    resources: ["+docs+"]\n", "    resources: ["+docs+"]\n    backend: gcp\n    params:\n      gcp_person_service_account: docs-reader@proj-1.iam.gserviceaccount.com\n", 1), "corp", strings.Repeat("c", 64)), "alice", strings.Repeat("a", 60)), "users: ["+strings.Repeat("a", 60)+", bob]", "all_users: true", 1) + gcpBackends(false), "beyond google.subject's 127"},
		"gcp person federated token false":                   {strings.Replace(idjagYAML(""), "    resources: ["+docs+"]\n", "    resources: ["+docs+"]\n    backend: gcp\n    params:\n      gcp_person_federated_token: \"false\"\n", 1) + gcpBackends(true), `gcp_person_federated_token must be "true"`},
		"gcp person federated token empty":                   {strings.Replace(idjagYAML(""), "    resources: ["+docs+"]\n", "    resources: ["+docs+"]\n    backend: gcp\n    params:\n      gcp_person_federated_token: \"\"\n", 1) + gcpBackends(true), "must set params.gcp_person_federated_token"},
		"gcp person scopes on federated":                     {strings.Replace(idjagYAML(""), "    resources: ["+docs+"]\n", "    resources: ["+docs+"]\n    backend: gcp\n    params:\n      gcp_person_federated_token: \"true\"\n      gcp_scopes: https://www.googleapis.com/auth/bigquery.readonly\n", 1) + gcpBackends(true), "gcp_scopes cannot narrow"},
		"person policy without users":                        {strings.Replace(idjagYAML(""), "users: [alice, bob]", "all_users: false", 1), "list users"},
		"ID-JAG lifetime cap":                                {idjagYAML("") + "id_jag:\n  max_assertion_lifetime: 8760h\n", "max_assertion_lifetime must be between"},
		"provider lifetime cap":                              {strings.Replace(idjagYAML(""), "trust_email: true", "trust_email: true\n    max_assertion_lifetime: 720h", 1), "max_assertion_lifetime must be between"},
		"cimd without allowed_hosts":                         {idjagYAML("") + "cimd:\n  enabled: true\n", "allowed_hosts is required"},
		"http identity provider off loopback":                {strings.Replace(idjagYAML(""), "issuer: "+idpIss, "issuer: http://idp.example.com", 1), "issuer_invalid"},
		"http jwks_uri off loopback":                         {strings.Replace(idjagYAML(""), "jwks_file: ${IDP_JWKS}", "jwks_uri: http://idp.example.net/jwks", 1), "scheme must be https"},
		"cimd bad denied client":                             {idjagYAML("") + "cimd:\n  enabled: true\n  allowed_hosts: [agents.example.com]\n  denied_clients: [\"agents.example.com/x\"]\n", "denied_clients"},
		"cimd wildcard TLD":                                  {idjagYAML("") + "cimd:\n  enabled: true\n  allowed_hosts: [\"*.com\"]\n", "two labels"},
		"cimd settings while disabled":                       {idjagYAML("") + "cimd:\n  allowed_hosts: [agents.example.com]\n", "cimd.enabled is false"},
		"registered client inside cimd hosts":                {strings.ReplaceAll(idjagYAML(""), keyClient, keyClient+"/app.json") + "cimd:\n  enabled: true\n  allowed_hosts: [client.example.com]\n", "may not be a client_id URL"},
		"keycloak policy for people without upstream_scope":  {strings.Replace(idjagYAML(""), "    resources: ["+docs+"]\n", "    resources: ["+docs+"]\n    backend: kc\n", 1) + "backends:\n  - name: default\n    type: jwt\n  - name: kc\n    type: keycloak\n    config:\n      token_endpoint: https://kc.example.com/realms/r/protocol/openid-connect/token\n      client_id: wag-gateway\n      client_auth: none\n", "must set params.upstream_scope"},
		"bad upstream_scope":                                 {strings.Replace(idjagYAML(""), "    resources: ["+docs+"]\n", "    resources: ["+docs+"]\n    backend: kc\n    params:\n      upstream_scope: \"a\\\\b\"\n", 1) + "backends:\n  - name: default\n    type: jwt\n  - name: kc\n    type: keycloak\n    config:\n      token_endpoint: https://kc.example.com/realms/r/protocol/openid-connect/token\n      client_id: wag-gateway\n      client_auth: none\n", "params.upstream_scope"},
		"upstream_scope outside the policy's scopes":         {strings.Replace(idjagYAML(""), "    resources: ["+docs+"]\n", "    resources: ["+docs+"]\n    backend: kc\n    params:\n      upstream_scope: docs:write\n", 1) + "backends:\n  - name: default\n    type: jwt\n  - name: kc\n    type: keycloak\n    config:\n      token_endpoint: https://kc.example.com/realms/r/protocol/openid-connect/token\n      client_id: wag-gateway\n      client_auth: none\n", "not in the policy's scopes.allowed"},
		"upstream_scope outside the policy's defaults":       {strings.Replace(strings.Replace(idjagYAML(""), "allowed: [docs:read]\n      default: [docs:read]", "allowed: [docs:read, docs:write]\n      default: [docs:read]", 1), "    resources: ["+docs+"]\n", "    resources: ["+docs+"]\n    backend: kc\n    params:\n      upstream_scope: docs:write\n", 1) + "backends:\n  - name: default\n    type: jwt\n  - name: kc\n    type: keycloak\n    config:\n      token_endpoint: https://kc.example.com/realms/r/protocol/openid-connect/token\n      client_id: wag-gateway\n      client_auth: none\n", "shares no scope with the policy's scopes.default"},
		"extra scope a policy grants":                        {strings.Replace(idjagYAML(""), "    resources: ["+docs+"]\n", "    resources: ["+docs+"]\n    backend: kc\n    params:\n      upstream_scope: docs:read\n", 1) + "backends:\n  - name: default\n    type: jwt\n  - name: kc\n    type: keycloak\n    config:\n      token_endpoint: https://kc.example.com/realms/r/protocol/openid-connect/token\n      client_id: wag-gateway\n      client_auth: none\n      extra_scopes_allowed: [docs:read]\n", "this policy grants it"},
		"extra scope offline_access":                         {strings.Replace(idjagYAML(""), "    resources: ["+docs+"]\n", "    resources: ["+docs+"]\n    backend: kc\n    params:\n      upstream_scope: docs:read\n", 1) + "backends:\n  - name: default\n    type: jwt\n  - name: kc\n    type: keycloak\n    config:\n      token_endpoint: https://kc.example.com/realms/r/protocol/openid-connect/token\n      client_id: wag-gateway\n      client_auth: none\n      extra_scopes_allowed: [profile, offline_access]\n", "offline_access"},
		"unknown upstream param":                             {strings.Replace(idjagYAML(""), "    resources: ["+docs+"]\n", "    resources: ["+docs+"]\n    backend: kc\n    params:\n      upstream_scope: docs:read\n      upstream_scopes: docs:read\n", 1) + "backends:\n  - name: default\n    type: jwt\n  - name: kc\n    type: keycloak\n    config:\n      token_endpoint: https://kc.example.com/realms/r/protocol/openid-connect/token\n      client_id: wag-gateway\n      client_auth: none\n", "unknown param"},
		"identity provider named like an issuer, other case": {strings.Replace(idjagYAML(""), "name: corp", "name: ACME", 1), "unique across issuers"},
		"client_credentials upstream for people":             {strings.Replace(idjagYAML(""), "    resources: ["+docs+"]\n", "    resources: ["+docs+"]\n    backend: hy\n    params:\n      upstream_scope: docs\n", 1) + "backends:\n  - name: default\n    type: jwt\n  - name: hy\n    type: hydra\n    config:\n      token_endpoint: https://hydra.example.com/oauth2/token\n      grant: client_credentials\n      client_id: wag-gateway\n      client_auth: private_key_jwt\n", "does not issue tokens for people"},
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

// TestIDJAGGatewayBounds: limits the gateway keeps on top of go/idjag.
func TestIDJAGGatewayBounds(t *testing.T) {
	e := setupIDJAG(t, "")
	for name, ov := range map[string]map[string]any{
		"long sub":     {"sub": strings.Repeat("a", 1025)},
		"scope syntax": {"scope": `docs:read do"cs`},
	} {
		status, body, _ := e.postAs(secretID, secret, form(e.idjag("00u-alice", secretID, ov)))
		// An invalid scope never reaches a token: refused, or (here, since
		// the provider's scopes list applies first) filtered out.
		filtered := name == "scope syntax" && status == 200 && body["scope"] == "docs:read"
		if !filtered && (status != 400 || body["error"] != "invalid_grant") {
			t.Errorf("%s: %d %v", name, status, body)
		}
	}
}

// gcpBackends is a backends section with a default jwt backend and a gcp
// backend in pool "people" (federated: returning federated tokens).
func gcpBackends(federated bool) string {
	mode := "      service_account: agents@proj-1.iam.gserviceaccount.com\n"
	if federated {
		mode = "      return_federated_token: true\n"
	}
	return "backends:\n  - name: default\n    type: jwt\n  - name: gcp\n    type: gcp\n    config:\n" +
		"      workload_identity_provider: projects/1/locations/global/workloadIdentityPools/people/providers/wag-gateway\n" + mode
}

// lockedBuffer is a log sink safe for the server's goroutines.
type lockedBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func jwtClaims(t *testing.T, tok string) map[string]any {
	t.Helper()
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %q", tok)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var c map[string]any
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

// TestIDJAGGCP issues a person's and an agent's Google Cloud tokens through
// fakes of STS and IAM Credentials, on separate pools: the subject tokens
// name the person and the client, or the agent, and each impersonates its
// own service account.
func TestIDJAGGCP(t *testing.T) {
	var mu sync.Mutex
	var subjectTokens, iamPaths []string
	google := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/token" {
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			// The provider accepts only JWTs for its own audience.
			if c := jwtClaims(t, body["subjectToken"]); "//"+strings.TrimPrefix(fmt.Sprint(c["aud"]), "https://") != body["audience"] {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"audience"}`))
				return
			}
			mu.Lock()
			subjectTokens = append(subjectTokens, body["subjectToken"])
			mu.Unlock()
			_, _ = w.Write([]byte(`{"access_token":"federated","token_type":"Bearer","expires_in":3600}`))
			return
		}
		mu.Lock()
		iamPaths = append(iamPaths, r.URL.Path)
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"accessToken": "sa-token", "expireTime": time.Now().Add(5 * time.Minute).UTC().Format(time.RFC3339)})
	}))
	defer google.Close()
	const aliceSA = "alice-docs@proj-1.iam.gserviceaccount.com"
	endpoints := "      sts_endpoint: " + google.URL + "/v1/token\n      iam_credentials_endpoint: " + google.URL + "\n"
	agents := "  - name: agents-gcp\n    issuer: acme\n    match:\n      workspace: [wrkspc_1]\n    resources: [https://gcp.example.com/agents]\n    backend: gcp-agents\n    token_ttl: 5m\n"
	yml := strings.Replace(idjagYAML(agents), "    resources: ["+docs+"]\n", "    resources: ["+docs+"]\n    backend: gcp\n    token_ttl: 5m\n    params:\n      gcp_person_service_account: "+aliceSA+"\n", 1) +
		gcpBackends(false) + endpoints +
		"  - name: gcp-agents\n    type: gcp\n    config:\n      workload_identity_provider: projects/1/locations/global/workloadIdentityPools/agents/providers/wag-gateway\n      service_account: agents@proj-1.iam.gserviceaccount.com\n" + endpoints
	logs := &lockedBuffer{}
	e := setupIDJAGLog(t, yml, logs)

	status, body, _ := e.postAs(secretID, secret, form(e.idjag("00u-alice", secretID, map[string]any{"scope": "docs:read", "resource": docs})))
	if status != 200 || body["access_token"] != "sa-token" || body["gcp_service_account"] != aliceSA {
		t.Fatalf("status %d %v", status, body)
	}
	status, body, _ = e.post(form(e.grant(nil), "resource", "https://gcp.example.com/agents"))
	if status != 200 || body["gcp_service_account"] != "agents@proj-1.iam.gserviceaccount.com" {
		t.Fatalf("agent: status %d %v", status, body)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(subjectTokens) != 2 || !strings.HasSuffix(iamPaths[0], "/serviceAccounts/"+aliceSA+":generateAccessToken") {
		t.Fatalf("calls %d %v", len(subjectTokens), iamPaths)
	}
	c := jwtClaims(t, subjectTokens[0])
	act, _ := c["act"].(map[string]any)
	if c["sub"] != "person@corp:alice" || c["subject_type"] != "person" || c["client_id"] != secretID || act["sub"] != secretID ||
		c["idjag_user"] != "alice" || c["idjag_policy"] != "people-docs" || c["iss"] != gwIssuer ||
		c["aud"] != "https://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/people/providers/wag-gateway" {
		t.Fatalf("person subject token claims %v", c)
	}
	a := jwtClaims(t, subjectTokens[1])
	if a["sub"] != "acme:"+sub || a["subject_type"] != "agent" || a["wag_policy"] != "agents-gcp" || a["client_id"] != nil || a["act"] != nil ||
		a["aud"] != "https://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/agents/providers/wag-gateway" {
		t.Fatalf("agent subject token claims %v", a)
	}
	for k := range a {
		if strings.HasPrefix(k, "idjag_") {
			t.Fatalf("agent subject token carries %s", k)
		}
	}
	// The audit line names the person, the client and the service account,
	// never a token.
	var audit string
	for _, l := range strings.Split(logs.String(), "\n") {
		if strings.Contains(l, "person alice via client") {
			audit = l
		}
	}
	if !strings.Contains(audit, "principal=\"serviceAccount:"+aliceSA+" via principal://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/people/subject/person@corp:alice\"") ||
		strings.Contains(audit, "sa-token") || strings.Contains(audit, "federated") || strings.Contains(audit, secret) {
		t.Fatalf("audit line %q", audit)
	}
}

// TestGCPSharedPoolOptIn: one pool for agents and people needs
// shared_with_agents on its backend.
func TestGCPSharedPoolOptIn(t *testing.T) {
	agents := "  - name: agents-gcp\n    issuer: acme\n    match:\n      workspace: [wrkspc_1]\n    resources: [https://gcp.example.com/agents]\n    backend: gcp\n"
	yml := strings.Replace(idjagYAML(agents), "    resources: ["+docs+"]\n", "    resources: ["+docs+"]\n    backend: gcp\n    params:\n      gcp_person_service_account: docs-reader@proj-1.iam.gserviceaccount.com\n", 1) +
		gcpBackends(false) + "      shared_with_agents: true\n"
	setupIDJAGYAML(t, yml) // builds
}
