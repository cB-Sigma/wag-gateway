package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/cB-Sigma/wag-gateway/backend"
	"github.com/cB-Sigma/wag-gateway/signing"
	"github.com/cB-Sigma/wag-gateway/wag"
)

const (
	provider = "projects/123456/locations/global/workloadIdentityPools/agents/providers/wag-gateway"
	sa       = "agents-reader@proj-1.iam.gserviceaccount.com"
)

func req() *backend.Request {
	return &backend.Request{Grant: &wag.Grant{Workspace: "wrkspc_1", AgentID: "agent_011"},
		Agent:        wag.AgentKey{Issuer: "https://wip", Subject: "wimse://wip/agent/agent_011"},
		Registration: "acme", Policy: "p", Resource: "https://gcp.example", TTL: 10 * time.Minute, Params: map[string]string{}}
}

type google struct {
	t          *testing.T
	ks         *signing.Keyset
	stsBodies  []map[string]string
	iamBodies  []map[string]any
	iamPaths   []string
	iamAuth    []string
	stsStatus  int
	stsError   string
	stsLife    int64
	iamStatus  int
	iamExpires time.Duration
}

// fake answers like sts.googleapis.com and iamcredentials.googleapis.com,
// verifying the subject token the way an OIDC provider would.
func (g *google) handler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.URL.Path == "/v1/token" {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		g.stsBodies = append(g.stsBodies, body)
		if g.stsStatus != 0 {
			w.WriteHeader(g.stsStatus)
			code := g.stsError
			if code == "" {
				code = "invalid_grant"
			}
			_, _ = w.Write([]byte(`{"error":"` + code + `","error_description":"rejected"}`))
			return
		}
		c := verify(g.t, g.ks, body["subjectToken"])
		if c["aud"] != "https://iam.googleapis.com/"+provider {
			g.t.Errorf("aud %v", c["aud"])
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "federated-token", "issued_token_type": tokenTypeAccess,
			"token_type": "Bearer", "expires_in": g.stsLife})
		return
	}
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	g.iamBodies, g.iamPaths, g.iamAuth = append(g.iamBodies, body), append(g.iamPaths, r.URL.EscapedPath()), append(g.iamAuth, r.Header.Get("Authorization"))
	if g.iamStatus != 0 {
		w.WriteHeader(g.iamStatus)
		_, _ = w.Write([]byte(`{"error":{"code":403,"message":"Permission 'iam.serviceAccounts.getAccessToken' denied","status":"PERMISSION_DENIED"}}`))
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"accessToken": "sa-token", "expireTime": time.Now().Add(g.iamExpires).UTC().Format(time.RFC3339)})
}

func verify(t *testing.T, ks *signing.Keyset, tok string) map[string]any {
	t.Helper()
	jws, err := jose.ParseSignedCompact(tok, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range ks.PublicKeys() {
		if p, err := jws.Verify(k.Key); err == nil {
			var c map[string]any
			_ = json.Unmarshal(p, &c)
			return c
		}
	}
	t.Fatal("subject token not signed by the gateway")
	return nil
}

func setup(t *testing.T, cfg Config, g *google) *Backend {
	t.Helper()
	ks, _ := signing.Generate("ES256")
	g.t, g.ks = t, ks
	if g.stsLife == 0 {
		g.stsLife = 3600
	}
	if g.iamExpires == 0 {
		g.iamExpires = 10 * time.Minute
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(g.handler))
	t.Cleanup(srv.Close)
	cfg.WorkloadIdentityProvider = provider
	cfg.STSEndpoint, cfg.IAMCredentialsEndpoint, cfg.AllowHTTP = srv.URL+"/v1/token", srv.URL, true // local fakes
	b, err := New("gcp", cfg, "https://wag.example.com", ks)
	if err != nil {
		t.Fatal(err)
	}
	b.http.Transport = srv.Client().Transport
	return b
}

func TestImpersonation(t *testing.T) {
	g := &google{}
	b := setup(t, Config{ServiceAccount: sa}, g)
	tok, err := b.Issue(context.Background(), req())
	if err != nil {
		t.Fatal(err)
	}
	s := g.stsBodies[0]
	if s["grantType"] != tokenExchange || s["audience"] != "//iam.googleapis.com/"+provider || s["subjectTokenType"] != tokenTypeJWT ||
		s["requestedTokenType"] != tokenTypeAccess || s["scope"] != cloudPlatform {
		t.Fatalf("sts body %v", s)
	}
	c := verify(t, g.ks, s["subjectToken"])
	if c["sub"] != "acme:wimse://wip/agent/agent_011" || c["iss"] != "https://wag.example.com" || c["wag_agent_id"] != "agent_011" {
		t.Fatalf("claims %v", c)
	}
	if life := c["exp"].(float64) - c["iat"].(float64); life > 300 {
		t.Fatalf("exchange JWT lives %vs", life)
	}
	if g.iamAuth[0] != "Bearer federated-token" || !strings.HasSuffix(g.iamPaths[0], "/serviceAccounts/"+sa+":generateAccessToken") ||
		g.iamBodies[0]["lifetime"] != "600s" {
		t.Fatalf("iam call %v %v %v", g.iamAuth, g.iamPaths, g.iamBodies)
	}
	if tok.AccessToken != "sa-token" || tok.ExpiresIn > 10*time.Minute || tok.ExpiresIn < 9*time.Minute || tok.Extra["gcp_service_account"] != sa {
		t.Fatalf("token %+v", tok)
	}
}

func TestPolicyServiceAccountAndScopes(t *testing.T) {
	g := &google{}
	b := setup(t, Config{ServiceAccount: sa}, g)
	r := req()
	r.Params = map[string]string{"gcp_service_account": "other-sa@proj-1.iam.gserviceaccount.com",
		"gcp_scopes": "https://www.googleapis.com/auth/devstorage.read_only"}
	tok, err := b.Issue(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	// generateAccessToken needs a cloud-platform caller token; the narrow
	// scope goes to the service account's token only.
	if !strings.Contains(g.iamPaths[0], "other-sa@") || g.stsBodies[0]["scope"] != cloudPlatform ||
		fmt.Sprint(g.iamBodies[0]["scope"]) != "[https://www.googleapis.com/auth/devstorage.read_only]" ||
		tok.Extra["gcp_scopes"] != "https://www.googleapis.com/auth/devstorage.read_only" {
		t.Fatalf("paths %v sts %v", g.iamPaths, g.stsBodies)
	}
}

func TestFederatedToken(t *testing.T) {
	// Google gives the federated token the JWT's expiry; the JWT follows the policy TTL.
	g := &google{stsLife: 600}
	b := setup(t, Config{ReturnFederatedToken: true}, g)
	tok, err := b.Issue(context.Background(), req())
	if err != nil || tok.AccessToken != "federated-token" || tok.ExpiresIn != 10*time.Minute || len(g.iamPaths) != 0 {
		t.Fatalf("%+v %v", tok, err)
	}
	if c := verify(t, g.ks, g.stsBodies[0]["subjectToken"]); c["exp"].(float64)-c["iat"].(float64) != 600 || c["wag_policy"] != "p" {
		t.Fatalf("direct mode JWT: %v", c)
	}
	// A federated token outliving the request is refused.
	g2 := &google{stsLife: 3600}
	b2 := setup(t, Config{ReturnFederatedToken: true}, g2)
	if _, err := b2.Issue(context.Background(), req()); err == nil {
		t.Fatal("a federated token outliving the policy must be refused")
	}
}

func TestFederatedModeIsExplicitAndExclusive(t *testing.T) {
	ks, _ := signing.Generate("ES256")
	if _, err := New("gcp", Config{WorkloadIdentityProvider: provider, ReturnFederatedToken: true, ServiceAccount: sa},
		"https://wag.example.com", ks); err == nil {
		t.Fatal("return_federated_token with a service_account accepted")
	}
	fed, _ := New("gcp", Config{WorkloadIdentityProvider: provider, ReturnFederatedToken: true}, "https://wag.example.com", ks)
	if err := fed.CheckPolicy("p", time.Hour, map[string]string{"gcp_service_account": sa}); err == nil {
		t.Fatal("impersonation on a federated-token backend accepted")
	}
	if err := fed.CheckPolicy("p", 2*time.Hour, nil); err == nil {
		t.Fatal("a federated token cannot live beyond 1h")
	}
	plain, _ := New("gcp", Config{WorkloadIdentityProvider: provider}, "https://wag.example.com", ks)
	if err := plain.CheckPolicy("p", time.Hour, nil); err == nil {
		t.Fatal("without a service account or return_federated_token there is nothing to issue")
	}
	if err := plain.CheckPolicy("p", 2*time.Hour, map[string]string{"gcp_service_account": sa}); err == nil {
		t.Fatal("over 1h needs allow_lifetime_extension")
	}
	ext, _ := New("gcp", Config{WorkloadIdentityProvider: provider, AllowLifetimeExtension: true}, "https://wag.example.com", ks)
	if err := ext.CheckPolicy("p", 2*time.Hour, map[string]string{"gcp_service_account": sa}); err != nil {
		t.Fatal(err)
	}
}

func TestFederatedScopes(t *testing.T) {
	g := &google{stsLife: 600}
	b := setup(t, Config{ReturnFederatedToken: true}, g)
	r := req()
	r.Params = map[string]string{"gcp_scopes": "https://www.googleapis.com/auth/bigquery.readonly"}
	if _, err := b.Issue(context.Background(), r); err == nil {
		t.Fatal("gcp_scopes on a federated-token backend: nothing confirms Google narrows the token")
	}
	if _, err := b.Issue(context.Background(), req()); err != nil || g.stsBodies[0]["scope"] != cloudPlatform {
		t.Fatalf("federated token: %v %v", err, g.stsBodies)
	}
}

func TestSubjectHash(t *testing.T) {
	g := &google{}
	b := setup(t, Config{ServiceAccount: sa, GoogleSubjectClaim: "wag_subject_hash"}, g)
	r := req()
	r.Agent.Subject = "wimse://" + strings.Repeat("x", 120)
	if _, err := b.Issue(context.Background(), r); err != nil {
		t.Fatalf("a long subject is fine when google.subject maps the hash: %v", err)
	}
	c := verify(t, g.ks, g.stsBodies[0]["subjectToken"])
	if h, _ := c["wag_subject_hash"].(string); len(h) != 32 {
		t.Fatalf("wag_subject_hash %v", c["wag_subject_hash"])
	}
}

func TestLongSubjectRefused(t *testing.T) {
	g := &google{}
	b := setup(t, Config{ServiceAccount: sa}, g)
	r := req()
	r.Agent.Subject = "wimse://" + strings.Repeat("x", 120)
	if _, err := b.Issue(context.Background(), r); err == nil || len(g.stsBodies) != 0 {
		t.Fatal("a subject beyond google.subject's 127 bytes must be refused before calling Google")
	}
}

func TestErrors(t *testing.T) {
	g := &google{stsStatus: 400}
	b := setup(t, Config{ServiceAccount: sa}, g)
	_, err := b.Issue(context.Background(), req())
	var be *backend.Error
	if !errors.As(err, &be) || !be.Refused || !strings.Contains(err.Error(), "invalid_grant") {
		t.Fatalf("sts refusal: %v", err)
	}
	g2 := &google{iamStatus: 403}
	b2 := setup(t, Config{ServiceAccount: sa}, g2)
	_, err = b2.Issue(context.Background(), req())
	if !errors.As(err, &be) || !be.Refused || !strings.Contains(err.Error(), "PERMISSION_DENIED") {
		t.Fatalf("iam refusal: %v", err)
	}
	if strings.Contains(err.Error(), "federated-token") {
		t.Fatal("errors must not contain tokens")
	}
	g3 := &google{stsStatus: 503}
	b3 := setup(t, Config{ServiceAccount: sa}, g3)
	if _, err = b3.Issue(context.Background(), req()); !errors.As(err, &be) || !be.Temporary {
		t.Fatalf("5xx: %v", err)
	}
	g6 := &google{stsStatus: 400, stsError: "invalid_scope"}
	b6 := setup(t, Config{ServiceAccount: sa}, g6)
	if _, err = b6.Issue(context.Background(), req()); err == nil || errors.As(err, &be) {
		t.Fatalf("invalid_scope is the gateway's configuration, not a refusal of the agent: %v", err)
	}
	g5 := &google{iamStatus: 404}
	b5 := setup(t, Config{ServiceAccount: sa}, g5)
	if _, err = b5.Issue(context.Background(), req()); err == nil || errors.As(err, &be) {
		t.Fatalf("an unknown service account is a configuration error, not a refusal of the agent: %v", err)
	}
	g4 := &google{iamExpires: 2 * time.Hour}
	b4 := setup(t, Config{ServiceAccount: sa}, g4)
	if _, err = b4.Issue(context.Background(), req()); err == nil {
		t.Fatal("a token outliving the requested lifetime must be refused")
	}
}

func TestConfigAndPolicyValidation(t *testing.T) {
	ks, _ := signing.Generate("ES256")
	for _, c := range []Config{
		{},
		{WorkloadIdentityProvider: "projects/abc/locations/global/workloadIdentityPools/p/providers/x"},
		{WorkloadIdentityProvider: provider, ServiceAccount: "me@gmail.com"},
		{WorkloadIdentityProvider: provider, Scopes: []string{"email"}},
		{WorkloadIdentityProvider: provider, STSEndpoint: "http://sts.local/v1/token"},
		{WorkloadIdentityProvider: provider, STSEndpoint: "https://sts.attacker.example/v1/token"},
		{WorkloadIdentityProvider: provider, STSEndpoint: "https://my-bucket.storage.googleapis.com/v1/token"},
		{WorkloadIdentityProvider: provider, GoogleSubjectClaim: "email"},
		{WorkloadIdentityProvider: provider, ReturnFederatedToken: true, Scopes: []string{"https://www.googleapis.com/auth/devstorage.read_only"}},
	} {
		if _, err := New("gcp", c, "https://wag.example.com", ks); err == nil {
			t.Errorf("accepted %+v", c)
		}
	}
	b, err := New("gcp", Config{WorkloadIdentityProvider: provider, ServiceAccount: sa}, "https://wag.example.com", ks)
	if err != nil {
		t.Fatal(err)
	}
	if r := b.ReservedAudiences(); len(r) != 2 || r[0] != "https://iam.googleapis.com/"+provider || r[1] != "//iam.googleapis.com/"+provider {
		t.Fatal(r)
	}
	custom, _ := New("gcp", Config{WorkloadIdentityProvider: provider, ServiceAccount: sa, Audience: "my-aud"}, "https://wag.example.com", ks)
	if r := custom.ReservedAudiences(); len(r) != 3 || r[2] != "my-aud" {
		t.Fatal("the default audience forms stay reserved with a custom audience:", r)
	}
	for _, ok := range []string{"123-compute@developer.gserviceaccount.com", "my-proj@appspot.gserviceaccount.com"} {
		if err := b.CheckPolicy("p", time.Hour, map[string]string{"gcp_service_account": ok}); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, p := range []map[string]string{
		{"gcp_service_account": "x"},
		{"gcp_scopes": "openid"},
		{"gcp_scope": cloudPlatform},
		{"service_account": sa}, // typo: must not fall back
	} {
		if err := b.CheckPolicy("p", time.Hour, p); err == nil {
			t.Errorf("accepted %v", p)
		}
	}
	if err := b.CheckPolicy("p", 13*time.Hour, map[string]string{"gcp_service_account": sa}); err == nil {
		t.Error("accepted 13h")
	}
}

func TestEdDSAKeyRefused(t *testing.T) {
	ks, _ := signing.Generate("EdDSA")
	if _, err := New("gcp", Config{WorkloadIdentityProvider: provider}, "https://wag.example.com", ks); err == nil {
		t.Fatal("Google Cloud does not accept EdDSA; the backend must refuse the configuration")
	}
}
