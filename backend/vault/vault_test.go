package vault

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"golang.org/x/crypto/ssh"

	"github.com/cB-Sigma/wag-gateway/backend"
	"github.com/cB-Sigma/wag-gateway/signing"
	"github.com/cB-Sigma/wag-gateway/sshcert"
	"github.com/cB-Sigma/wag-gateway/wag"
)

const gwIssuer = "https://wag.example.com"

// fakeVault implements the few Vault endpoints the backend uses.
type fakeVault struct {
	t           *testing.T
	keys        *signing.Keyset
	ca          ssh.Signer
	mu          sync.Mutex
	leaseTTL    int64 // lease_duration returned by logins and token create
	renewable   bool
	explicitMax int64
	period      int64
	revoked     []string
	logins      []map[string]any // decoded login JWT claims
	created     []map[string]any
	signed      []map[string]any
	selfTok     string
	failSSH     bool
}

func newFakeVault(t *testing.T, keys *signing.Keyset) (*fakeVault, *httptest.Server) {
	t.Helper()
	_, caKey, _ := ed25519.GenerateKey(rand.Reader)
	ca, err := ssh.NewSignerFromKey(caKey)
	if err != nil {
		t.Fatal(err)
	}
	fv := &fakeVault{t: t, keys: keys, ca: ca, leaseTTL: 300, selfTok: "hvs.self"}
	srv := httptest.NewTLSServer(http.HandlerFunc(fv.serve))
	t.Cleanup(srv.Close)
	return fv, srv
}

func (fv *fakeVault) verifyJWT(tok string) (map[string]any, error) {
	jws, err := jose.ParseSignedCompact(tok, []jose.SignatureAlgorithm{jose.ES256, jose.EdDSA})
	if err != nil {
		return nil, err
	}
	for _, k := range fv.keys.PublicKeys() {
		if p, err := jws.Verify(k.Key); err == nil {
			var c map[string]any
			_ = json.Unmarshal(p, &c)
			return c, nil
		}
	}
	return nil, errors.New("bad signature")
}

func (fv *fakeVault) serve(w http.ResponseWriter, r *http.Request) {
	fv.mu.Lock()
	defer fv.mu.Unlock()
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	tok := r.Header.Get("X-Vault-Token")
	auth := func(token string, ttl int64) {
		_ = json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{"client_token": token, "lease_duration": ttl}})
	}
	deny := func() {
		w.WriteHeader(403)
		_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{"permission denied"}})
	}
	switch r.URL.Path {
	case "/v1/auth/jwt/login":
		c, err := fv.verifyJWT(body["jwt"].(string))
		wantAud := "vault"
		if c["sub"] == "gateway" {
			wantAud = "vault-gateway"
		}
		if err != nil || c["aud"] != wantAud || c["iss"] != gwIssuer {
			w.WriteHeader(400)
			_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{"invalid jwt"}})
			return
		}
		c["_role"] = body["role"]
		fv.logins = append(fv.logins, c)
		if c["sub"] == "gateway" {
			auth(fv.selfTok, 3600)
			return
		}
		auth("hvs.agent", fv.leaseTTL)
	case "/v1/auth/approle/login":
		if body["role_id"] != "rid" || body["secret_id"] != "sid" {
			deny()
			return
		}
		auth(fv.selfTok, 3600)
	case "/v1/auth/token/create/wag-agents":
		if tok != fv.selfTok {
			deny()
			return
		}
		fv.created = append(fv.created, body)
		auth("hvs.child", fv.leaseTTL)
	case "/v1/auth/token/lookup-self":
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
			"ttl": fv.leaseTTL, "renewable": fv.renewable, "explicit_max_ttl": fv.explicitMax, "period": fv.period,
		}})
	case "/v1/auth/token/revoke-self":
		fv.revoked = append(fv.revoked, tok)
		w.WriteHeader(204)
	case "/v1/ssh/sign/agents":
		if tok != fv.selfTok {
			deny()
			return
		}
		if fv.failSSH {
			w.WriteHeader(500)
			return
		}
		fv.signed = append(fv.signed, body)
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(body["public_key"].(string)))
		if err != nil {
			w.WriteHeader(400)
			return
		}
		cert := &ssh.Certificate{
			Key: pub, CertType: ssh.UserCert, KeyId: body["key_id"].(string), Serial: 42,
			ValidPrincipals: strings.Split(body["valid_principals"].(string), ","),
			ValidAfter:      uint64(time.Now().Add(-time.Minute).Unix()), ValidBefore: uint64(time.Now().Add(5 * time.Minute).Unix()),
		}
		if err := cert.SignCert(rand.Reader, fv.ca); err != nil {
			w.WriteHeader(500)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
			"signed_key": string(ssh.MarshalAuthorizedKey(cert)), "serial_number": "2a",
		}})
	default:
		http.NotFound(w, r)
	}
}

func newBackend(t *testing.T, srv *httptest.Server, keys *signing.Keyset, cfg Config) *Backend {
	t.Helper()
	cfg.Address = srv.URL
	b, err := New("vault", cfg, gwIssuer, keys, false)
	if err != nil {
		t.Fatal(err)
	}
	b.c.http.Transport = srv.Client().Transport
	return b
}

func request(ttl time.Duration, params map[string]string) *backend.Request {
	return &backend.Request{
		Grant: &wag.Grant{Workspace: "w1", AgentID: "a1"},
		Agent: wag.AgentKey{Issuer: "https://wip.example", Subject: "agent/1"}, Registration: "acme", Policy: "p",
		Resource: "https://vault.example.com", Scopes: []string{"read"}, TTL: ttl, Params: params,
	}
}

func TestJWTLoginPerAgent(t *testing.T) {
	ks, _ := signing.Generate("ES256")
	fv, srv := newFakeVault(t, ks)
	b := newBackend(t, srv, ks, Config{Auth: AuthConfig{Method: AuthJWT, Role: "wag-default"}})
	tok, err := b.Issue(context.Background(), request(5*time.Minute, map[string]string{"vault_role": "triage"}))
	if err != nil {
		t.Fatal(err)
	}
	if tok.AccessToken != "hvs.agent" || tok.ExpiresIn != 5*time.Minute {
		t.Fatalf("%+v", tok)
	}
	c := fv.logins[0]
	if c["sub"] != "acme:agent/1" || c["wag_workspace"] != "w1" || c["_role"] != "triage" || c["wag_policy"] != "p" {
		t.Fatalf("login claims %v", c)
	}
	if _, ok := c["nickname"]; ok {
		t.Fatal("nickname forwarded")
	}
	// The raw grant is never forwarded: the login JWT is signed by the gateway.
	if c["iss"] != gwIssuer {
		t.Fatal("login JWT not issued by the gateway")
	}
}

func TestLeaseLongerThanPolicyFailsClosed(t *testing.T) {
	ks, _ := signing.Generate("ES256")
	fv, srv := newFakeVault(t, ks)
	fv.leaseTTL = 3600
	b := newBackend(t, srv, ks, Config{Auth: AuthConfig{Method: AuthJWT, Role: "r"}})
	if _, err := b.Issue(context.Background(), request(5*time.Minute, nil)); err == nil {
		t.Fatal("long lease accepted")
	}
	if len(fv.revoked) != 1 || fv.revoked[0] != "hvs.agent" {
		t.Fatalf("token not revoked: %v", fv.revoked)
	}
	fv.leaseTTL = 0 // never expires
	if _, err := b.Issue(context.Background(), request(5*time.Minute, nil)); err == nil {
		t.Fatal("non-expiring token accepted")
	}
	// Renewable past the policy: refused even though the first lease fits.
	fv.leaseTTL, fv.renewable = 300, true
	if _, err := b.Issue(context.Background(), request(5*time.Minute, nil)); err == nil {
		t.Fatal("renewable token without explicit max accepted")
	}
	fv.explicitMax = 300
	if _, err := b.Issue(context.Background(), request(5*time.Minute, nil)); err != nil {
		t.Fatalf("renewable with explicit max within policy: %v", err)
	}
	fv.period = 300
	if _, err := b.Issue(context.Background(), request(5*time.Minute, nil)); err == nil {
		t.Fatal("periodic token accepted")
	}
	// Policy of 4m: a 5m token is refused (only seconds of slack).
	fv.period, fv.renewable = 0, false
	if _, err := b.Issue(context.Background(), request(4*time.Minute, nil)); err == nil {
		t.Fatal("token one minute longer than policy accepted")
	}
}

func TestAppRoleChildToken(t *testing.T) {
	ks, _ := signing.Generate("ES256")
	fv, srv := newFakeVault(t, ks)
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "rid"), []byte("rid\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "sid"), []byte("sid"), 0o600)
	b := newBackend(t, srv, ks, Config{
		Auth:  AuthConfig{Method: AuthAppRole, RoleIDFile: filepath.Join(dir, "rid"), SecretIDFile: filepath.Join(dir, "sid")},
		Token: TokenConfig{Role: "wag-agents", Policies: []string{"default-agent"}},
	})
	tok, err := b.Issue(context.Background(), request(5*time.Minute, map[string]string{"vault_policies": "kv-read, db-read"}))
	if err != nil {
		t.Fatal(err)
	}
	if tok.AccessToken != "hvs.child" {
		t.Fatalf("%+v", tok)
	}
	c := fv.created[0]
	pol, _ := json.Marshal(c["policies"])
	if string(pol) != `["kv-read","db-read"]` || c["ttl"] != "300s" || c["renewable"] != false {
		t.Fatalf("create body %v", c)
	}
	meta := c["meta"].(map[string]any)
	if meta["wag_sub"] != "agent/1" || meta["wag_registration"] != "acme" {
		t.Fatalf("meta %v", meta)
	}
	// Self token is cached.
	if _, err := b.Issue(context.Background(), request(5*time.Minute, nil)); err != nil {
		t.Fatal(err)
	}
	// Re-login after the self token is rejected (at most every 30 s).
	clock := time.Now().Add(time.Minute)
	b.now = func() time.Time { return clock }
	fv.selfTok = "hvs.self2"
	if _, err := b.Issue(context.Background(), request(5*time.Minute, nil)); err != nil {
		t.Fatalf("re-login: %v", err)
	}
}

func TestConfigValidation(t *testing.T) {
	ks, _ := signing.Generate("ES256")
	bad := []Config{
		{Address: "http://vault:8200", Auth: AuthConfig{Method: AuthJWT, Role: "r"}},
		{Address: "https://vault:8200", Auth: AuthConfig{Method: "token"}},
		{Address: "https://vault:8200", Auth: AuthConfig{Method: AuthJWT}},
		{Address: "https://vault:8200", Auth: AuthConfig{Method: AuthAppRole}},
		{Address: "https://vault:8200", Auth: AuthConfig{Method: AuthKubernetes, Role: "r"}},
		{Address: "https://vault:8200", Mode: ModeSSH, Auth: AuthConfig{Method: AuthKubernetes, Role: "r"}},
		{Address: "https://vault:8200", Mode: "x", Auth: AuthConfig{Method: AuthJWT, Role: "r"}},
		{Address: "https://vault:8200", Auth: AuthConfig{Method: AuthJWT, Role: "../sys"}},
		{Address: "https://vault:8200", Auth: AuthConfig{Method: AuthJWT, Role: "r", Audience: "urn:vault"}},
	}
	for i, c := range bad {
		if _, err := New("v", c, gwIssuer, ks, false); err == nil {
			t.Errorf("case %d accepted", i)
		}
	}
}

func TestSSHSign(t *testing.T) {
	ks, _ := signing.Generate("ES256")
	fv, srv := newFakeVault(t, ks)
	b := newBackend(t, srv, ks, Config{Mode: ModeSSH, Auth: AuthConfig{Method: AuthJWT, Role: "gateway"}, SSH: SSHConfig{Role: "agents", MaxTTL: 10 * time.Minute}})
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	sp, _ := ssh.NewPublicKey(pub)
	cert, err := b.Sign(context.Background(), &sshcert.SignRequest{
		PublicKey: string(ssh.MarshalAuthorizedKey(sp)), Principals: []string{"deploy"}, TTL: time.Hour, KeyID: "wag:acme:agent/1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(cert.Certificate, "ssh-ed25519-cert-v01@openssh.com ") {
		t.Fatalf("%q", cert.Certificate)
	}
	if fv.signed[0]["ttl"] != "600s" || fv.signed[0]["valid_principals"] != "deploy" || fv.signed[0]["cert_type"] != "user" {
		t.Fatalf("sign body %v", fv.signed[0])
	}
	if fv.logins[0]["sub"] != "gateway" {
		t.Fatal("ssh mode should log in as the gateway itself")
	}
	if _, err := b.Issue(context.Background(), request(time.Minute, nil)); err == nil {
		t.Fatal("ssh-mode backend issued a token")
	}
}

func personRequest(ttl time.Duration) *backend.Request {
	return &backend.Request{
		Person: &backend.Person{User: "alice", IdentityProvider: "corp", Issuer: "https://idp.example.com", Subject: "00u1",
			ClientID: "desk-agent"},
		Policy: "people", Resource: "https://vault.example.com", Scopes: []string{"read"}, TTL: ttl,
	}
}

func TestPeople(t *testing.T) {
	ks, _ := signing.Generate("ES256")
	fv, srv := newFakeVault(t, ks)
	b := newBackend(t, srv, ks, Config{Auth: AuthConfig{Method: AuthJWT, Role: "people"}})
	if !b.SupportsPeople() {
		t.Fatal("token mode should support people")
	}
	if _, err := b.Issue(context.Background(), personRequest(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	c := fv.logins[0]
	act, _ := c["act"].(map[string]any)
	if c["sub"] != "alice" || c["subject_type"] != "person" || c["client_id"] != "desk-agent" || act["sub"] != "desk-agent" ||
		c["idjag_identity_provider"] != "corp" || c["idjag_sub"] != "00u1" || c["idjag_policy"] != "people" {
		t.Fatalf("login claims %v", c)
	}
	if _, ok := c["wag_gateway"]; ok {
		t.Fatal("a person's login carries wag_gateway, which agent roles bind")
	}
	for k := range c {
		if strings.HasPrefix(k, "wag_") {
			t.Fatalf("agent claim %s in a person's login", k)
		}
	}
	// Agents' logins say subject_type agent.
	if _, err := b.Issue(context.Background(), request(5*time.Minute, nil)); err != nil {
		t.Fatal(err)
	}
	if fv.logins[1]["subject_type"] != "agent" {
		t.Fatalf("agent login %v", fv.logins[1])
	}
	// A request naming both, or neither, is refused.
	both := personRequest(5 * time.Minute)
	both.Grant = &wag.Grant{}
	if _, err := b.Issue(context.Background(), both); err == nil {
		t.Fatal("request with agent and person accepted")
	}
	if _, err := b.Issue(context.Background(), &backend.Request{TTL: time.Minute}); err == nil {
		t.Fatal("request with neither accepted")
	}

	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "rid"), []byte("rid"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "sid"), []byte("sid"), 0o600)
	b2 := newBackend(t, srv, ks, Config{
		Auth:  AuthConfig{Method: AuthAppRole, RoleIDFile: filepath.Join(dir, "rid"), SecretIDFile: filepath.Join(dir, "sid")},
		Token: TokenConfig{Role: "wag-agents", Policies: []string{"people"}},
	})
	if _, err := b2.Issue(context.Background(), personRequest(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	cr := fv.created[len(fv.created)-1]
	meta := cr["meta"].(map[string]any)
	if cr["display_name"] != "idjag-alice" || meta["idjag_user"] != "alice" || meta["idjag_client"] != "desk-agent" || meta["subject_type"] != "person" {
		t.Fatalf("create body %v", cr)
	}
}
