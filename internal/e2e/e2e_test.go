// Package e2e exercises the gateway end to end: YAML config, token endpoint,
// policy, JWT backend, and verification of the issued token.
package e2e

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cB-Sigma/wag-gateway/config"
	"github.com/cB-Sigma/wag-gateway/mockissuer"
	"github.com/cB-Sigma/wag-gateway/protectedresource"
	"github.com/cB-Sigma/wag-gateway/wag/keys"
)

const (
	gwIssuer = "https://wag.example.com"
	wipIss   = "https://identity.example.com/issuers/iss_acme"
	mcp      = "https://mcp.example.com/mcp"
	sub      = "wimse://identity.example.com/issuers/iss_acme/agent/agent_1"
)

type env struct {
	t   *testing.T
	wip *mockissuer.Issuer
	srv *httptest.Server
}

func setup(t *testing.T, extra string) *env {
	t.Helper()
	return setupLog(t, extra, io.Discard)
}

// setupLog is setup with the gateway's log written to w.
func setupLog(t *testing.T, extra string, w io.Writer) *env {
	t.Helper()
	wip, err := mockissuer.New(wipIss, nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "wip.jwks"), wip.JWKS(), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WIP_JWKS", filepath.Join(dir, "wip.jwks"))
	yml := `
issuer: ` + gwIssuer + `
insecure_dev: true
signing:
  generate: true
issuers:
  - name: acme
    issuer: ` + wipIss + `
    keys:
      jwks_file: ${WIP_JWKS}
policies:
  - name: triage
    issuer: acme
    match:
      workspace: [wrkspc_1]
    resources: [` + mcp + `]
    scopes:
      allowed: [tickets:read, comments:write]
      default: [tickets:read]
    token_ttl: 5m
` + extra
	f, err := config.Parse([]byte(yml))
	if err != nil {
		t.Fatal(err)
	}
	rt, err := config.Build(context.Background(), f, slog.New(slog.NewTextHandler(w, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rt.Close)
	srv := httptest.NewServer(rt.Handler)
	t.Cleanup(srv.Close)
	return &env{t: t, wip: wip, srv: srv}
}

func (e *env) grant(overrides map[string]any) string {
	e.t.Helper()
	c := map[string]any{"workspace": "wrkspc_1", "agent_id": "agent_1", "tenant": "iss_acme"}
	for k, v := range overrides {
		c[k] = v
	}
	tok, err := e.wip.Mint(sub, gwIssuer, c)
	if err != nil {
		e.t.Fatal(err)
	}
	return tok
}

func (e *env) post(form url.Values) (int, map[string]any, http.Header) {
	e.t.Helper()
	resp, err := http.PostForm(e.srv.URL+"/token", form)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	var body map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&body)
	return resp.StatusCode, body, resp.Header
}

func form(assertion string, kv ...string) url.Values {
	v := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {assertion}}
	for i := 0; i+1 < len(kv); i += 2 {
		v.Add(kv[i], kv[i+1])
	}
	return v
}

func TestTokenExchange(t *testing.T) {
	e := setup(t, "")
	status, body, hdr := e.post(form(e.grant(nil), "resource", mcp, "scope", "tickets:read"))
	if status != 200 {
		t.Fatalf("status %d %v", status, body)
	}
	if hdr.Get("Cache-Control") != "no-store" {
		t.Fatal("missing no-store")
	}
	if body["token_type"] != "Bearer" || body["expires_in"].(float64) != 300 || body["scope"] != "tickets:read" {
		t.Fatalf("body %v", body)
	}
	if _, ok := body["refresh_token"]; ok {
		t.Fatal("refresh token issued")
	}

	// Verify the access token as an MCP server would, using the JWKS.
	resp, err := http.Get(e.srv.URL + "/jwks.json")
	if err != nil {
		t.Fatal(err)
	}
	jwks, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	ks, err := keys.NewStatic(jwks)
	if err != nil {
		t.Fatal(err)
	}
	v := &protectedresource.Verifier{Issuer: gwIssuer, Audiences: []string{mcp}, Keys: ks}
	c, err := v.Verify(context.Background(), body["access_token"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if c.Subject != "acme:"+sub || c.WAG.Workspace != "wrkspc_1" || c.WAG.Policy != "triage" || c.ClientID != "wag:acme" {
		t.Fatalf("claims %+v", c)
	}
	// Wrong audience at another resource server.
	v2 := &protectedresource.Verifier{Issuer: gwIssuer, Audiences: []string{"https://other.example"}, Keys: ks}
	if _, err := v2.Verify(context.Background(), body["access_token"].(string)); err == nil {
		t.Fatal("token accepted at another resource")
	}
}

func TestRefusals(t *testing.T) {
	e := setup(t, "")
	cases := []struct {
		name   string
		form   url.Values
		status int
		code   string
	}{
		{"wrong grant type", url.Values{"grant_type": {"client_credentials"}}, 400, "unsupported_grant_type"},
		{"no assertion", url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}}, 400, "invalid_request"},
		{"no resource", form(e.grant(nil)), 400, "invalid_target"},
		{"resource not allowed", form(e.grant(nil), "resource", "https://other.example/mcp"), 400, "invalid_target"},
		{"fragment resource", form(e.grant(nil), "resource", mcp+"#x"), 400, "invalid_target"},
		{"scope not allowed", form(e.grant(nil), "resource", mcp, "scope", "admin"), 400, "invalid_scope"},
		{"agent not allowed", form(e.grant(map[string]any{"workspace": "wrkspc_2"}), "resource", mcp), 400, "invalid_grant"},
		{"repeated param", form(e.grant(nil), "resource", mcp, "resource", mcp), 400, "invalid_request"},
		{"garbage", form("x.y.z", "resource", mcp), 400, "invalid_grant"},
	}
	for _, c := range cases {
		status, body, _ := e.post(c.form)
		if status != c.status || body["error"] != c.code {
			t.Errorf("%s: %d %v", c.name, status, body)
		}
		if d, _ := body["error_description"].(string); d == "" {
			t.Errorf("%s: no description", c.name)
		}
	}
}

func TestReplayOnlyAfterPolicy(t *testing.T) {
	e := setup(t, "")
	g := e.grant(nil)
	// Refused by policy: the jti must not be consumed.
	if status, _, _ := e.post(form(g, "resource", "https://other.example/mcp")); status != 400 {
		t.Fatal("expected refusal")
	}
	if status, body, _ := e.post(form(g, "resource", mcp)); status != 200 {
		t.Fatalf("after policy refusal: %d %v", status, body)
	}
	status, body, _ := e.post(form(g, "resource", mcp))
	if status != 400 || body["error"] != "invalid_grant" || !strings.Contains(body["error_description"].(string), "already been used") {
		t.Fatalf("replay: %d %v", status, body)
	}
}

func TestMetadata(t *testing.T) {
	e := setup(t, "")
	resp, err := http.Get(e.srv.URL + "/.well-known/oauth-authorization-server")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var md map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&md)
	if md["issuer"] != gwIssuer || md["token_endpoint"] != gwIssuer+"/token" {
		t.Fatalf("%v", md)
	}
	gt, _ := json.Marshal(md["grant_types_supported"])
	gp, _ := json.Marshal(md["authorization_grant_profiles_supported"])
	if !strings.Contains(string(gt), "jwt-bearer") || !strings.Contains(string(gp), "grant-profile:wag") {
		t.Fatalf("%v", md)
	}
	resp2, _ := http.Get(e.srv.URL + "/token")
	resp2.Body.Close()
	if resp2.StatusCode != 405 {
		t.Fatalf("GET /token: %d", resp2.StatusCode)
	}
}

func TestContentTypeAndSize(t *testing.T) {
	e := setup(t, "")
	resp, err := http.Post(e.srv.URL+"/token", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatalf("json body: %d", resp.StatusCode)
	}
	big := "grant_type=x&assertion=" + strings.Repeat("a", 70<<10)
	resp, err = http.Post(e.srv.URL+"/token", "application/x-www-form-urlencoded", strings.NewReader(big))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatalf("big body: %d", resp.StatusCode)
	}
}

func TestConfigRejectsIssuerOnlyPolicy(t *testing.T) {
	f, err := config.Parse([]byte(`
issuer: https://wag.example.com
insecure_dev: true
signing: {generate: true}
issuers:
  - name: acme
    issuer: https://identity.example.com/issuers/x
    keys: {jwks: {keys: []}}
policies:
  - name: everyone
    issuer: acme
    resources: [https://mcp.example.com]
`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := config.Build(context.Background(), f, nil); err == nil {
		t.Fatal("issuer-only policy accepted")
	}
	if _, err := config.Parse([]byte("issuer: x\nunknown_field: 1\n")); err == nil {
		t.Fatal("unknown field accepted")
	}
}

func TestConfigRejectsEmptyMatchers(t *testing.T) {
	base := `
issuer: https://wag.example.com
insecure_dev: true
signing: {generate: true}
issuers:
  - name: acme
    issuer: https://identity.example.com/issuers/x
    keys: {jwks: {keys: []}}
policies:
  - name: p
    issuer: acme
    resources: [https://mcp.example.com]
    match:
`
	for _, m := range []string{
		"      workspace:\n      agent_id: [a1]\n",
		"      workspace: []\n      agent_id: [a1]\n",
		"      workspace: [\"\"]\n      agent_id: [a1]\n",
		"      claims: {roles: []}\n      agent_id: [a1]\n",
	} {
		if _, err := config.Parse([]byte(base + m)); err == nil {
			t.Errorf("accepted:\n%s", m)
		}
	}
	t.Setenv("EMPTY_WS", "")
	if _, err := config.Parse([]byte(base + "      workspace: [${EMPTY_WS}]\n")); err == nil {
		t.Error("empty env var accepted")
	}
	t.Setenv("NL", "a\nb: c")
	if _, err := config.Parse([]byte("issuer: ${NL}\n")); err == nil {
		t.Error("newline env var accepted")
	}
	if _, err := config.Parse([]byte("issuer: https://a.example\n---\nissuer: https://b.example\n")); err == nil {
		t.Error("multi-document config accepted")
	}
}

func TestPathIssuerAndMetadata(t *testing.T) {
	wip, _ := mockissuer.New(wipIss, nil)
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "wip.jwks"), wip.JWKS(), 0o600)
	f, err := config.Parse([]byte(`
issuer: https://wag.example.com/oauth2
insecure_dev: true
signing: {generate: true}
issuers:
  - name: acme
    issuer: ` + wipIss + `
    keys: {jwks_file: ` + filepath.Join(dir, "wip.jwks") + `}
policies:
  - name: p
    issuer: acme
    match: {workspace: [w1]}
    resources: [` + mcp + `]
`))
	if err != nil {
		t.Fatal(err)
	}
	rt, err := config.Build(context.Background(), f, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(rt.Handler)
	defer srv.Close()
	for path, want := range map[string]int{
		"/.well-known/oauth-authorization-server/oauth2": 200,
		"/oauth2/.well-known/openid-configuration":       200,
		"/.well-known/openid-configuration/oauth2":       200,
		"/oauth2/jwks.json":                              200,
		"/.well-known/oauth-authorization-server":        404,
		"/jwks.json":        404,
		"/oauth2/authorize": 400,
	} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("%s: %d, want %d", path, resp.StatusCode, want)
		}
	}
	tok, _ := wip.Mint(sub, "https://wag.example.com/oauth2", map[string]any{"workspace": "w1"})
	resp, err := http.PostForm(srv.URL+"/oauth2/token", form(tok, "resource", mcp))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("path issuer token: %d", resp.StatusCode)
	}
	resp, _ = http.Get(srv.URL + "/.well-known/oauth-authorization-server/oauth2")
	var md map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&md)
	resp.Body.Close()
	if md["token_endpoint"] != "https://wag.example.com/oauth2/token" || md["authorization_endpoint"] == nil {
		t.Fatalf("%v", md)
	}
}

func TestEmptyParamsAndArrayClaims(t *testing.T) {
	e := setup(t, "")
	// scope= is treated as absent: the default scope applies.
	status, body, _ := e.post(form(e.grant(nil), "resource", mcp, "scope", ""))
	if status != 200 || body["scope"] != "tickets:read" {
		t.Fatalf("%d %v", status, body)
	}
	if _, ok := body["issued_token_type"]; ok {
		t.Fatal("issued_token_type in jwt-bearer response")
	}
}

func TestReservedAudienceRefused(t *testing.T) {
	wip, _ := mockissuer.New(wipIss, nil)
	jf := filepath.Join(t.TempDir(), "jwks")
	_ = os.WriteFile(jf, wip.JWKS(), 0o600)
	for _, extra := range []string{`
backends:
  - name: default
    type: jwt
  - name: entra
    type: entra
    config: {tenant_id: t1, client_id: c1, credential: {source: self}}
`, `
backends:
  - name: default
    type: jwt
  - name: kc
    type: keycloak
    config: {token_endpoint: "https://mcp.example.com/mcp", client_id: gw, client_auth: private_key_jwt}
`} {
		f, err := config.Parse([]byte(`
issuer: https://wag.example.com
insecure_dev: true
signing: {generate: true}
issuers:
  - name: acme
    issuer: https://identity.example.com/issuers/x
    keys: {jwks_file: ` + jf + `}
policies:
  - name: p
    issuer: acme
    match: {workspace: [w1]}
    resources: [api://AzureADTokenExchange, https://mcp.example.com/mcp]
` + extra))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := config.Build(context.Background(), f, slog.New(slog.NewTextHandler(io.Discard, nil))); err == nil || !strings.Contains(err.Error(), "impersonate") {
			t.Errorf("reserved audience accepted: %v", err)
		}
	}
}

// fakeSTS answers AssumeRoleWithWebIdentity with fixed credentials.
func fakeSTS(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.PostForm.Get("Action") != "AssumeRoleWithWebIdentity" || r.PostForm.Get("WebIdentityToken") == "" {
			http.Error(w, "bad request", 400)
			return
		}
		exp := time.Now().Add(15 * time.Minute).UTC().Format(time.RFC3339)
		_, _ = w.Write([]byte(`<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials>
<AccessKeyId>ASIAEXAMPLE</AccessKeyId><SecretAccessKey>secret</SecretAccessKey><SessionToken>session</SessionToken>
<Expiration>` + exp + `</Expiration></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestAWSCredentialsResponse(t *testing.T) {
	sts := fakeSTS(t)
	e := setup(t, `
  - name: aws-readers
    issuer: acme
    match: {workspace: [wrkspc_1]}
    resources: [https://aws.example.test]
    backend: aws
    token_ttl: 15m
max_token_ttl: 15m
backends:
  - name: default
    type: jwt
  - name: aws
    type: aws
    config:
      sts_endpoint: `+sts.URL+`
      role_arn: arn:aws:iam::123456789012:role/agents
`)
	status, body, _ := e.post(form(e.grant(nil), "resource", "https://aws.example.test"))
	if status != 200 {
		t.Fatalf("status %d %v", status, body)
	}
	c, _ := body["aws_credentials"].(map[string]any)
	if body["token_type"] != "N_A" || body["issued_token_type"] != "urn:wag-gateway:token-type:aws-credentials" ||
		body["access_token"] != "session" || body["expires_in"].(float64) > 900 || c["Version"] != float64(1) ||
		c["AccessKeyId"] != "ASIAEXAMPLE" || body["aws_role_arn"] != "arn:aws:iam::123456789012:role/agents" {
		t.Fatalf("response %v", body)
	}
	// The jwt backend's responses keep their shape: no issued_token_type, no extras.
	status, body, _ = e.post(form(e.grant(nil), "resource", mcp))
	if status != 200 || body["issued_token_type"] != nil || len(body) != 4 {
		t.Fatalf("jwt response changed: %v", body)
	}
}

func TestConfigFederationChecks(t *testing.T) {
	wip, err := mockissuer.New(wipIss, nil)
	if err != nil {
		t.Fatal(err)
	}
	jwks := filepath.Join(t.TempDir(), "wip.jwks")
	if err := os.WriteFile(jwks, wip.JWKS(), 0o600); err != nil {
		t.Fatal(err)
	}
	base := `
issuer: https://wag.example.com
insecure_dev: true
signing: {generate: true}
max_token_ttl: 1h
issuers:
  - name: acme
    issuer: https://identity.example.com/issuers/x
    keys: {jwks_file: ` + jwks + `}
`
	gcp := `
  - name: gcp
    type: gcp
    config:
      workload_identity_provider: projects/1/locations/global/workloadIdentityPools/agents/providers/wag-gateway
      service_account: agents@proj-1.iam.gserviceaccount.com
`
	cases := map[string]string{
		"audience of a backend's own credential": `
backends:
  - name: default
    type: jwt` + gcp + `
policies:
  - name: p
    issuer: acme
    match: {workspace: [w]}
    resources: [https://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/agents/providers/wag-gateway]
`,
		"below STS's minimum session": `
backends:
  - name: aws
    type: aws
    config: {role_arn: "arn:aws:iam::123456789012:role/agents"}
policies:
  - name: p
    issuer: acme
    match: {workspace: [w]}
    resources: [https://aws.example.test]
    backend: aws
    token_ttl: 5m
`,
		"both use the audience": `
backends:` + gcp + `
  - name: aws
    type: aws
    config:
      role_arn: "arn:aws:iam::123456789012:role/agents"
      audience: https://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/agents/providers/wag-gateway
`,
		"both return federated tokens and impersonate": `
backends:` + gcp + `
  - name: gcp-direct
    type: gcp
    config:
      workload_identity_provider: projects/1/locations/global/workloadIdentityPools/agents/providers/other
      return_federated_token: true
`,
		"narrow it with a session policy": `
backends:
  - name: aws
    type: aws
    config: {role_arn: "arn:aws:iam::123456789012:role/agents"}
policies:
  - name: narrow
    issuer: acme
    match: {workspace: [w]}
    resources: [https://aws.example.test/narrow]
    backend: aws
    token_ttl: 30m
    params: {aws_session_policy: '{"Version":"2012-10-17","Statement":[]}'}
  - name: wide
    issuer: acme
    match: {workspace: [w]}
    resources: [https://aws.example.test/wide]
    backend: aws
    token_ttl: 30m
`,
		`unknown param "role_arn"`: `
backends:
  - name: aws
    type: aws
    config: {role_arn: "arn:aws:iam::123456789012:role/agents"}
policies:
  - name: p
    issuer: acme
    match: {workspace: [w]}
    resources: [https://aws.example.test]
    backend: aws
    token_ttl: 30m
    params: {role_arn: "arn:aws:iam::123456789012:role/admin"}
`,
	}
	for name, yml := range cases {
		f, err := config.Parse([]byte(base + yml))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		_, err = config.Build(context.Background(), f, nil)
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("want an error about %s, got %v", name, err)
		}
	}
}
