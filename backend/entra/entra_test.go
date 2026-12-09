package entra

import (
	"context"
	"encoding/json"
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

	"github.com/cB-Sigma/wag-gateway/backend"
	"github.com/cB-Sigma/wag-gateway/signing"
	"github.com/cB-Sigma/wag-gateway/wag"
)

type fakeEntra struct {
	mu       sync.Mutex
	requests []url.Values
	imds     int
	keys     *signing.Keyset
	t        *testing.T
}

func (f *fakeEntra) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /tenant-1/oauth2/v2.0/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.mu.Lock()
		f.requests = append(f.requests, r.PostForm)
		f.mu.Unlock()
		form := r.PostForm
		if form.Get("client_assertion_type") != assertionType || form.Get("grant_type") != "client_credentials" {
			w.WriteHeader(400)
			return
		}
		a := form.Get("client_assertion")
		switch {
		case form.Get("fmi_path") != "":
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "fmi-for-" + form.Get("fmi_path"), "expires_in": 3600})
		case strings.HasPrefix(a, "fmi-for-"):
			if strings.TrimPrefix(a, "fmi-for-") != form.Get("client_id") {
				w.WriteHeader(401)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid_client"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "agent-token-" + form.Get("client_id"), "expires_in": 3599})
		default:
			if f.keys != nil {
				jws, err := jose.ParseSignedCompact(a, []jose.SignatureAlgorithm{jose.ES256})
				if err != nil {
					w.WriteHeader(401)
					return
				}
				var ok bool
				for _, k := range f.keys.PublicKeys() {
					if p, err := jws.Verify(k.Key); err == nil {
						var c map[string]any
						_ = json.Unmarshal(p, &c)
						ok = c["aud"] == exchangeAudience && c["sub"] == "urn:wag-gateway:backend:entra" && c["iss"] == "https://wag.example.com"
					}
				}
				if !ok {
					w.WriteHeader(401)
					return
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "app-token", "expires_in": 3599})
		}
	})
	mux.HandleFunc("GET /imds", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Metadata") != "true" || r.URL.Query().Get("resource") != exchangeAudience {
			w.WriteHeader(400)
			return
		}
		f.mu.Lock()
		f.imds++
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "mi-token"})
	})
	return mux
}

func newBackend(t *testing.T, cfg Config, keys *signing.Keyset) (*Backend, *fakeEntra) {
	t.Helper()
	fe := &fakeEntra{keys: keys, t: t}
	srv := httptest.NewTLSServer(fe.handler())
	t.Cleanup(srv.Close)
	cfg.Authority, cfg.TenantID = srv.URL, "tenant-1"
	if cfg.Credential.Source == CredManagedIdentity {
		cfg.Credential.IMDSEndpoint = srv.URL + "/imds"
	}
	b, err := New("entra", cfg, "https://wag.example.com", keys)
	if err != nil {
		t.Fatal(err)
	}
	b.http.Transport = srv.Client().Transport
	return b, fe
}

func req(reg, agentID, sub string) *backend.Request {
	return &backend.Request{Grant: &wag.Grant{AgentID: agentID}, Agent: wag.AgentKey{Issuer: "https://wip", Subject: sub},
		Registration: reg, Resource: "https://graph.microsoft.com", TTL: 5 * time.Minute}
}

func TestAppModeSelfCredential(t *testing.T) {
	ks, _ := signing.Generate("ES256")
	b, fe := newBackend(t, Config{ClientID: "app-1", Credential: Credential{Source: CredSelf}}, ks)
	tok, err := b.Issue(context.Background(), req("acme", "a1", "s1"))
	if err != nil {
		t.Fatal(err)
	}
	if tok.AccessToken != "app-token" || !tok.LifetimeSetDownstream || tok.ExpiresIn < 59*time.Minute || tok.Scopes[0] != "https://graph.microsoft.com/.default" {
		t.Fatalf("%+v", tok)
	}
	if fe.requests[0].Get("scope") != "https://graph.microsoft.com/.default" || fe.requests[0].Get("client_id") != "app-1" {
		t.Fatalf("%v", fe.requests[0])
	}
	// Cached for the same scope.
	if _, err := b.Issue(context.Background(), req("acme", "a2", "s2")); err != nil {
		t.Fatal(err)
	}
	if len(fe.requests) != 1 {
		t.Fatalf("not cached: %d requests", len(fe.requests))
	}
	// The raw WAG is never sent: the assertion is the gateway's own JWT.
	if strings.Count(fe.requests[0].Get("client_assertion"), ".") != 2 {
		t.Fatal("assertion is not a JWT")
	}
}

func TestManagedIdentityAndFile(t *testing.T) {
	b, fe := newBackend(t, Config{ClientID: "app-1", Credential: Credential{Source: CredManagedIdentity}}, nil)
	r := req("acme", "a1", "s1")
	r.Params = map[string]string{"entra_scope": "api://custom/.default"}
	if _, err := b.Issue(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if fe.imds != 1 || fe.requests[0].Get("client_assertion") != "mi-token" || fe.requests[0].Get("scope") != "api://custom/.default" {
		t.Fatalf("%d %v", fe.imds, fe.requests)
	}
	f := filepath.Join(t.TempDir(), "token")
	_ = os.WriteFile(f, []byte("file-token\n"), 0o600)
	b2, fe2 := newBackend(t, Config{ClientID: "app-1", Credential: Credential{Source: CredFile, TokenFile: f}}, nil)
	if _, err := b2.Issue(context.Background(), req("acme", "a1", "s1")); err != nil {
		t.Fatal(err)
	}
	if fe2.requests[0].Get("client_assertion") != "file-token" {
		t.Fatal(fe2.requests[0])
	}
}

func TestAgentIDMode(t *testing.T) {
	ks, _ := signing.Generate("ES256")
	b, fe := newBackend(t, Config{ClientID: "blueprint-1", Mode: ModeAgentID, Credential: Credential{Source: CredSelf}, Agents: []AgentMapping{
		{Registration: "acme", AgentID: "a1", AgentIdentityID: "agent-identity-1"},
		{Registration: "acme", Sub: "s2", AgentIdentityID: "agent-identity-2"},
	}}, ks)
	tok, err := b.Issue(context.Background(), req("acme", "a1", "x"))
	if err != nil {
		t.Fatal(err)
	}
	if tok.AccessToken != "agent-token-agent-identity-1" {
		t.Fatal(tok.AccessToken)
	}
	step1, step2 := fe.requests[0], fe.requests[1]
	if step1.Get("client_id") != "blueprint-1" || step1.Get("fmi_path") != "agent-identity-1" || step1.Get("scope") != exchangeAudience+"/.default" {
		t.Fatalf("step1 %v", step1)
	}
	if step2.Get("client_id") != "agent-identity-1" || step2.Get("client_assertion") != "fmi-for-agent-identity-1" {
		t.Fatalf("step2 %v", step2)
	}
	if tok, err := b.Issue(context.Background(), req("acme", "", "s2")); err != nil || tok.AccessToken != "agent-token-agent-identity-2" {
		t.Fatalf("sub mapping: %v %v", err, tok)
	}
	// Unmapped agent, or same agent_id under another registration: refused.
	for _, r := range []*backend.Request{req("acme", "a9", "s9"), req("other", "a1", "s1")} {
		_, err := b.Issue(context.Background(), r)
		var be *backend.Error
		if err == nil || !errorsAs(err, &be) || !be.Refused {
			t.Fatalf("expected refusal, got %v", err)
		}
	}
}

func TestConfigValidation(t *testing.T) {
	bad := []Config{
		{ClientID: "a", Credential: Credential{Source: CredSelf}},
		{TenantID: "t", Credential: Credential{Source: CredSelf}},
		{TenantID: "t/../x", ClientID: "a", Credential: Credential{Source: CredSelf}},
		{TenantID: "t", ClientID: "a", Credential: Credential{Source: "secret"}},
		{TenantID: "t", ClientID: "a", Mode: ModeAgentID, Credential: Credential{Source: CredSelf}},
		{TenantID: "t", ClientID: "a", Mode: ModeAgentID, Credential: Credential{Source: CredSelf}, Agents: []AgentMapping{{Registration: "r", AgentID: "a", Sub: "s", AgentIdentityID: "i"}}},
		{TenantID: "t", ClientID: "a", Authority: "http://login", Credential: Credential{Source: CredSelf}},
	}
	ks, _ := signing.Generate("ES256")
	for i, c := range bad {
		if _, err := New("e", c, "https://wag.example.com", ks); err == nil {
			t.Errorf("case %d accepted", i)
		}
	}
}
