package e2e

import (
	"context"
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
	"time"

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
