package e2e

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cB-Sigma/wag-gateway/config"
	"github.com/cB-Sigma/wag-gateway/mockissuer"
)

// fakePDP answers AuthZEN or OPA requests with a configurable reply.
type fakePDP struct {
	mu     sync.Mutex
	reply  string
	status int
	delay  time.Duration
	last   map[string]any
	calls  int
}

func (p *fakePDP) handler(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	reply, status, delay := p.reply, p.status, p.delay
	var body map[string]any
	b, _ := io.ReadAll(r.Body)
	_ = json.Unmarshal(b, &body)
	p.last, p.calls = body, p.calls+1
	p.mu.Unlock()
	time.Sleep(delay)
	if status != 0 {
		w.WriteHeader(status)
	}
	_, _ = w.Write([]byte(reply))
}

func (p *fakePDP) set(reply string, status int, delay time.Duration) {
	p.mu.Lock()
	p.reply, p.status, p.delay = reply, status, delay
	p.mu.Unlock()
}

func TestExternalPolicyAuthZEN(t *testing.T) {
	pdp := &fakePDP{reply: `{"decision": true}`}
	srv := httptest.NewServer(http.HandlerFunc(pdp.handler))
	defer srv.Close()
	e := setup(t, `    external_policy: pdp
  - name: open
    issuer: acme
    match:
      workspace: [wrkspc_open]
    resources: [https://open.example.com]
    external_policy: none
external_policies:
  - name: pdp
    type: authzen
    url: `+srv.URL+`
    timeout: 300ms
`)
	// Allowed by both.
	status, body, _ := e.post(form(e.grant(nil), "resource", mcp))
	if status != 200 {
		t.Fatalf("%d %v", status, body)
	}
	pdp.mu.Lock()
	subj, _ := pdp.last["subject"].(map[string]any)
	res, _ := pdp.last["resource"].(map[string]any)
	act, _ := pdp.last["action"].(map[string]any)
	pdp.mu.Unlock()
	if subj["type"] != "agent" || subj["id"] != "acme:"+sub || res["id"] != mcp || act["name"] != "issue_credential" {
		t.Fatalf("request %v", pdp.last)
	}
	props, _ := subj["properties"].(map[string]any)
	if props["workspace"] != "wrkspc_1" || props["registration"] != "acme" {
		t.Fatalf("subject properties %v", props)
	}

	// Every non-allow is a refusal, and the grant is not spent.
	for name, c := range map[string]struct {
		reply  string
		status int
		delay  time.Duration
	}{
		"deny":        {`{"decision": false}`, 0, 0},
		"500":         {`{"decision": true}`, 500, 0},
		"garbage":     {`<html>`, 0, 0},
		"no decision": {`{"context": {}}`, 0, 0},
		"slow":        {`{"decision": true}`, 0, time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			pdp.set(c.reply, c.status, c.delay)
			g := e.grant(nil)
			status, body, _ := e.post(form(g, "resource", mcp))
			// A "no" or an unusable answer is final; a PDP that fails
			// (5xx) or does not answer in time is a retryable 503.
			want, code := 400, "invalid_grant"
			if name == "500" || name == "slow" {
				want, code = 503, "temporarily_unavailable"
			}
			if status != want || body["error"] != code {
				t.Fatalf("%d %v", status, body)
			}
			// The same grant still works once the PDP allows: the refusal did
			// not consume it.
			pdp.set(`{"decision": true}`, 0, 0)
			if status, body, _ := e.post(form(g, "resource", mcp)); status != 200 {
				t.Fatalf("retry: %d %v", status, body)
			}
		})
	}

	// A policy with external_policy: none does not ask.
	pdp.set(`{"decision": false}`, 0, 0)
	pdp.mu.Lock()
	before := pdp.calls
	pdp.mu.Unlock()
	if status, body, _ := e.post(form(e.grant(map[string]any{"workspace": "wrkspc_open"}), "resource", "https://open.example.com")); status != 200 {
		t.Fatalf("none: %d %v", status, body)
	}
	pdp.mu.Lock()
	defer pdp.mu.Unlock()
	if pdp.calls != before {
		t.Fatal("a policy with external_policy: none asked the PDP")
	}
}

func TestExternalPolicyOPAForPeople(t *testing.T) {
	pdp := &fakePDP{reply: `{"result": {"allow": true}}`}
	srv := httptest.NewServer(http.HandlerFunc(pdp.handler))
	defer srv.Close()
	e := setupIDJAG(t, "", `external_policies:
  - name: opa
    type: opa
    url: `+srv.URL+`/v1/data/wag/allow
external_policy: opa
`)
	g := e.idjag("00u-alice", secretID, nil)
	status, body, _ := e.postAs(secretID, secret, form(g))
	if status != 200 {
		t.Fatalf("%d %v", status, body)
	}
	pdp.mu.Lock()
	in, _ := pdp.last["input"].(map[string]any)
	subj, _ := in["subject"].(map[string]any)
	props, _ := subj["properties"].(map[string]any)
	ctx, _ := in["context"].(map[string]any)
	pdp.mu.Unlock()
	if subj["type"] != "user" || subj["id"] != "alice" || props["client_id"] != secretID || props["identity_provider"] != "corp" || ctx["grant_type"] != "id-jag" {
		t.Fatalf("input %v", in)
	}
	// The identity at the identity provider, not only the local user, so a
	// decision is never reused for another identity linked to alice.
	if _, ok := props["email_link"]; ok || props["idp_subject"] != "00u-alice" || props["idp_issuer"] == "" || props["linked_by"] != "subject" {
		t.Fatalf("subject properties %v", props)
	}
	// An undefined rule (no result) is a refusal, worded like every other
	// refusal for a person.
	pdp.set(`{}`, 0, 0)
	status, body, _ = e.postAs(secretID, secret, form(e.idjag("00u-alice", secretID, nil)))
	if status != 400 || body["error"] != "access_denied" {
		t.Fatalf("%d %v", status, body)
	}
	_, unlinked, _ := e.postAs(secretID, secret, form(e.idjag("00u-nobody", secretID, nil)))
	if body["error_description"] != unlinked["error_description"] {
		t.Fatalf("PDP refusal %q differs from an unlinked person's %q", body["error_description"], unlinked["error_description"])
	}
}

func TestExternalPolicyConfig(t *testing.T) {
	for name, tc := range map[string]struct{ extra, want string }{
		"unknown name": {"    external_policy: nope\n", `external_policy "nope" is not in external_policies`},
		"unknown top":  {"external_policy: nope\n", `external_policy "nope" is not in external_policies`},
		"bad type":     {"external_policies:\n  - name: p\n    type: xacml\n    url: https://pdp.example.com\n", "type must be"},
		"opa path":     {"external_policies:\n  - name: p\n    type: opa\n    url: https://opa.example.com/allow\n", "names a rule"},
		"name none":    {"external_policies:\n  - name: none\n    type: opa\n    url: https://opa.example.com/v1/data/x\n", "not none"},
		"token file": {"external_policies:\n  - name: p\n    type: authzen\n    url: https://pdp.example.com\n    bearer_token_file: /nonexistent/token\n",
			"bearer_token_file must be readable"},
		"ca file": {"external_policies:\n  - name: p\n    type: authzen\n    url: https://pdp.example.com\n    ca_file: /nonexistent/ca.pem\n", "ca_file"},
		"cert alone": {"external_policies:\n  - name: p\n    type: authzen\n    url: https://pdp.example.com\n    cert_file: /nonexistent/c.pem\n",
			"go together"},
		"userinfo":       {"external_policies:\n  - name: p\n    type: authzen\n    url: https://u:p@pdp.example.com\n", "without userinfo"},
		"relative":       {"external_policies:\n  - name: p\n    type: authzen\n    url: /pdp\n", "https URL"},
		"max_concurrent": {"external_policies:\n  - name: p\n    type: authzen\n    url: https://pdp.example.com\n    max_concurrent: 5000\n", "max_concurrent"},
		"duplicate": {"external_policies:\n  - name: p\n    type: authzen\n    url: https://pdp.example.com\n  - name: p\n    type: authzen\n    url: https://pdp2.example.com\n",
			"unique"},
		"unused":     {"external_policies:\n  - name: p\n    type: authzen\n    url: https://pdp.example.com\n", "not used by any policy"},
		"empty name": {"external_policies:\n  - name: \"\"\n    type: authzen\n    url: https://pdp.example.com\n", "external policy name"},
	} {
		t.Run(name, func(t *testing.T) {
			f, err := config.Parse([]byte(baseYAML(t) + tc.extra))
			if err == nil {
				_, err = config.Build(context.Background(), f, slog.New(slog.NewTextHandler(io.Discard, nil)))
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v; want %q", err, tc.want)
			}
		})
	}
}

// Without insecure_dev, an http PDP URL is refused.
func TestExternalPolicyHTTPNeedsInsecureDev(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalECPrivateKey(k)
	keyFile := filepath.Join(t.TempDir(), "signing.pem")
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	y := strings.Replace(strings.Replace(baseYAML(t), "insecure_dev: true\n", "", 1), "  generate: true\n", "  key_file: "+keyFile+"\n", 1) +
		"external_policies:\n  - name: p\n    type: authzen\n    url: http://pdp.example.com\n"
	f, err := config.Parse([]byte(y))
	if err == nil {
		_, err = config.Build(context.Background(), f, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}
	if err == nil || !strings.Contains(err.Error(), "https URL") {
		t.Fatalf("got %v", err)
	}
}

// A policy without external_policy uses the top-level one; only an
// explicit "none" opts out.
func TestExternalPolicyInherited(t *testing.T) {
	pdp := &fakePDP{reply: `{"decision": false}`}
	srv := httptest.NewServer(http.HandlerFunc(pdp.handler))
	defer srv.Close()
	e := setup(t, `  - name: other
    issuer: acme
    match:
      workspace: [wrkspc_2]
    resources: [https://other.example.com]
`+pdpYAML(srv.URL, ""))
	for _, c := range []struct{ ws, res string }{{"wrkspc_1", mcp}, {"wrkspc_2", "https://other.example.com"}} {
		status, body, _ := e.post(form(e.grant(map[string]any{"workspace": c.ws}), "resource", c.res))
		if status != 400 || body["error"] != "invalid_grant" {
			t.Errorf("%s: %d %v; the PDP said no", c.ws, status, body)
		}
	}
	if _, _, _, n := pdp.request(); n != 2 {
		t.Fatalf("%d PDP calls; want 2", n)
	}
}

// baseYAML is a minimal valid configuration ending inside its one policy,
// so policy fields or top-level keys can be appended.
func baseYAML(t *testing.T) string {
	t.Helper()
	wip, err := mockissuer.New(wipIss, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "wip.jwks")
	if err := os.WriteFile(p, wip.JWKS(), 0o600); err != nil {
		t.Fatal(err)
	}
	return "issuer: " + gwIssuer + "\ninsecure_dev: true\nsigning:\n  generate: true\nissuers:\n  - name: acme\n    issuer: " + wipIss +
		"\n    keys:\n      jwks_file: " + p + "\npolicies:\n  - name: triage\n    issuer: acme\n    match:\n      workspace: [w]\n    resources: [" + mcp + "]\n"
}

// pdpRequest returns the last request the PDP received (AuthZEN body).
func (p *fakePDP) request() (subj, res, ctx map[string]any, calls int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	subj, _ = p.last["subject"].(map[string]any)
	res, _ = p.last["resource"].(map[string]any)
	ctx, _ = p.last["context"].(map[string]any)
	return subj, res, ctx, p.calls
}

func pdpYAML(url string, extra string) string {
	return "external_policies:\n  - name: pdp\n    type: authzen\n    url: " + url + "\n    timeout: 500ms\n" + extra + "external_policy: pdp\n"
}

// The PDP is asked about the resource exactly as the token names it. Other
// spellings of the same URL are refused by the gateway before the PDP is
// asked, so the PDP can never allow a spelling the gateway treats as a
// different resource, or the reverse.
func TestExternalPolicyCanonicalResource(t *testing.T) {
	pdp := &fakePDP{reply: `{"decision": true}`}
	srv := httptest.NewServer(http.HandlerFunc(pdp.handler))
	defer srv.Close()
	e := setup(t, pdpYAML(srv.URL, ""))
	for _, spelling := range []string{
		strings.Replace(mcp, "https://mcp.", "https://MCP.", 1), mcp + "/", strings.Replace(mcp, ".com", ".com:443", 1),
		strings.Replace(mcp, "/mcp", "/%6Dcp", 1), strings.Replace(mcp, "https:", "HTTPS:", 1), mcp + "?x=1",
	} {
		_, _, _, before := pdp.request()
		status, body, _ := e.post(form(e.grant(nil), "resource", spelling))
		if status != 400 || body["error"] != "invalid_target" {
			t.Errorf("%s: %d %v", spelling, status, body)
		}
		if _, _, _, after := pdp.request(); after != before {
			t.Errorf("%s: the PDP was asked", spelling)
		}
	}
	status, body, _ := e.post(form(e.grant(nil), "resource", mcp))
	if status != 200 {
		t.Fatalf("%d %v", status, body)
	}
	_, res, _, _ := pdp.request()
	if res["id"] != mcp {
		t.Fatalf("PDP asked about %v; want %s", res["id"], mcp)
	}
	if aud := claimsOf(t, body["access_token"].(string))["aud"]; aud != mcp {
		t.Fatalf("token aud %v; the PDP was asked about %s", aud, mcp)
	}
}

// The PDP is asked about the scopes and params the credential is issued
// with, and a cached yes is never reused for a broader request.
func TestExternalPolicyAskedWhatIsIssued(t *testing.T) {
	pdp := &fakePDP{reply: `{"decision": true}`}
	srv := httptest.NewServer(http.HandlerFunc(pdp.handler))
	defer srv.Close()
	e := setup(t, "    params: {vault_role: triage-role}\n"+pdpYAML(srv.URL, "    cache_ttl: 1m\n"))

	// No scope asked for: the policy's default is what is granted and asked.
	status, body, _ := e.post(form(e.grant(nil), "resource", mcp))
	if status != 200 {
		t.Fatalf("%d %v", status, body)
	}
	_, res, ctx, calls := pdp.request()
	props, _ := res["properties"].(map[string]any)
	params, _ := props["params"].(map[string]any)
	if fmt.Sprint(ctx["scopes"]) != "[tickets:read]" || ctx["grant_type"] != "wag" || params["vault_role"] != "triage-role" || props["backend"] != "default" ||
		ctx["token_ttl"] != float64(300) || ctx["max_token_ttl"] != float64(300) {
		t.Fatalf("request: resource %v context %v", res, ctx)
	}
	if _, ok := props["ssh_principals"]; ok {
		t.Fatalf("ssh_principals for a resource that is not an SSH resource: %v", props)
	}

	// The same question is answered from the cache.
	if status, _, _ := e.post(form(e.grant(nil), "resource", mcp)); status != 200 {
		t.Fatal(status)
	}
	if _, _, _, n := pdp.request(); n != calls {
		t.Fatalf("identical request not cached (%d calls, want %d)", n, calls)
	}
	// A broader request is asked again, and the PDP's no holds.
	pdp.set(`{"decision": false}`, 0, 0)
	status, body, _ = e.post(form(e.grant(nil), "resource", mcp, "scope", "tickets:read comments:write"))
	if status != 400 || body["error"] != "invalid_grant" {
		t.Fatalf("broader request: %d %v", status, body)
	}
	_, _, ctx, n := pdp.request()
	if n != calls+1 || fmt.Sprint(ctx["scopes"]) != "[tickets:read comments:write]" {
		t.Fatalf("broader request: %d calls, scopes %v", n, ctx["scopes"])
	}
}

// For a policy's SSH resource, the PDP sees every principal /ssh/sign may
// sign for and the certificate lifetime.
func TestExternalPolicySSHPrincipals(t *testing.T) {
	pdp := &fakePDP{reply: `{"decision": true}`}
	srv := httptest.NewServer(http.HandlerFunc(pdp.handler))
	defer srv.Close()
	const sshRes = "https://ssh.example.com/sign"
	e := setup(t, `  - name: shell
    issuer: acme
    match:
      workspace: [wrkspc_1]
    resources: [`+sshRes+`]
    params: {ssh_backend: vault-ssh, ssh_resource: `+sshRes+`, ssh_principals: "deploy, ops, deploy", ssh_ttl: 2m}
backends:
  - name: default
    type: jwt
  - name: vault-ssh
    type: vault
    config:
      address: http://127.0.0.1:1
      mode: ssh
      auth: {method: jwt, role: wag-gateway}
      ssh: {mount: ssh, role: agents, max_ttl: 10m}
`+pdpYAML(srv.URL, ""))
	status, body, _ := e.post(form(e.grant(nil), "resource", sshRes))
	if status != 200 {
		t.Fatalf("%d %v", status, body)
	}
	_, res, _, _ := pdp.request()
	props, _ := res["properties"].(map[string]any)
	if fmt.Sprint(props["ssh_principals"]) != "[deploy ops]" || props["ssh_ttl"] != float64(120) {
		t.Fatalf("resource properties %v", props)
	}

	// /ssh/sign asks again, about the exact certificate.
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	sign := func() (int, map[string]any) {
		b, _ := json.Marshal(map[string]any{"public_key": string(ssh.MarshalAuthorizedKey(sp)), "principals": []string{"ops"}})
		r, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/ssh/sign", strings.NewReader(string(b)))
		r.Header.Set("Authorization", "Bearer "+body["access_token"].(string))
		r.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	pdp.set(`{"decision": false}`, 0, 0)
	if status, out := sign(); status != 403 || out["error"] != "access_denied" {
		t.Fatalf("PDP no: %d %v", status, out)
	}
	pdp.mu.Lock()
	act, _ := pdp.last["action"].(map[string]any)
	sres, _ := pdp.last["resource"].(map[string]any)
	pdp.mu.Unlock()
	sprops, _ := sres["properties"].(map[string]any)
	if act["name"] != "sign_ssh_certificate" || sres["id"] != sshRes || fmt.Sprint(sprops["ssh_principals"]) != "[ops]" {
		t.Fatalf("sign request: action %v resource %v", act, sres)
	}
	if ttl, _ := sprops["ssh_ttl"].(float64); ttl <= 0 || ttl > 120 {
		t.Fatalf("ssh_ttl %v", sprops["ssh_ttl"])
	}
	pdp.set(`{"decision": true}`, 503, 0)
	if status, out := sign(); status != 503 || out["error"] != "temporarily_unavailable" {
		t.Fatalf("PDP down: %d %v", status, out)
	}
	// Allowed: the request reaches the CA (unreachable here, so 502).
	pdp.set(`{"decision": true}`, 0, 0)
	if status, out := sign(); status != 502 {
		t.Fatalf("PDP yes: %d %v", status, out)
	}
}

// claimsOf decodes a JWT's claims without verifying it.
func claimsOf(t *testing.T, jwt string) map[string]any {
	t.Helper()
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %q", jwt)
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	var c map[string]any
	if err != nil || json.Unmarshal(b, &c) != nil {
		t.Fatalf("claims of %q", jwt)
	}
	return c
}
