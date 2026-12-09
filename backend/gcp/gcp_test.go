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

const personSA = "alice-docs@proj-1.iam.gserviceaccount.com"

func personReq() *backend.Request {
	return &backend.Request{Person: &backend.Person{User: "alice", IdentityProvider: "corp", Issuer: "https://idp.example.com",
		Subject: "00u-alice", ClientID: "desk-agent", EmailLink: "el-1"},
		Policy: "people-docs", Resource: "https://gcp.example", TTL: 10 * time.Minute,
		Params: map[string]string{"gcp_person_service_account": personSA}}
}

func TestPersonImpersonation(t *testing.T) {
	g := &google{}
	b := setup(t, Config{ServiceAccount: sa}, g)
	if !backend.SupportsPeople(b) || b.PeopleParam() != "gcp_person_service_account" {
		t.Fatal("an impersonating backend supports people through gcp_person_service_account")
	}
	tok, err := b.Issue(context.Background(), personReq())
	if err != nil {
		t.Fatal(err)
	}
	c := verify(t, g.ks, g.stsBodies[0]["subjectToken"])
	act, _ := c["act"].(map[string]any)
	if c["sub"] != "person@corp:alice" || c["subject_type"] != "person" || c["client_id"] != "desk-agent" || act["sub"] != "desk-agent" ||
		c["idjag_user"] != "alice" || c["idjag_identity_provider"] != "corp" || c["idjag_sub"] != "00u-alice" ||
		c["idjag_iss"] != "https://idp.example.com" || c["idjag_policy"] != "people-docs" || c["idjag_resource"] != "https://gcp.example" ||
		c["idjag_email_link"] != "el-1" || c["aud"] != "https://iam.googleapis.com/"+provider {
		t.Fatalf("person claims %v", c)
	}
	for k := range c {
		if strings.HasPrefix(k, "wag_") && k != "wag_subject_hash" {
			t.Fatalf("a person's JWT carries agent claim %s", k)
		}
	}
	if _, ok := c["idjag_tenant"]; ok {
		t.Fatal("empty tenant must be omitted")
	}
	if life := c["exp"].(float64) - c["iat"].(float64); life > 300 {
		t.Fatalf("exchange JWT lives %vs", life)
	}
	// The person's own service account, never the agents' default.
	if !strings.HasSuffix(g.iamPaths[0], "/serviceAccounts/"+personSA+":generateAccessToken") || g.iamBodies[0]["lifetime"] != "600s" ||
		tok.Extra["gcp_service_account"] != personSA || tok.ExpiresIn > 10*time.Minute {
		t.Fatalf("iam %v %v token %+v", g.iamPaths, g.iamBodies, tok)
	}
}

func TestAgentClaimsUnchanged(t *testing.T) {
	g := &google{}
	b := setup(t, Config{ServiceAccount: sa}, g)
	if _, err := b.Issue(context.Background(), req()); err != nil {
		t.Fatal(err)
	}
	c := verify(t, g.ks, g.stsBodies[0]["subjectToken"])
	if c["sub"] != "acme:wimse://wip/agent/agent_011" || c["subject_type"] != "agent" || c["wag_registration"] != "acme" ||
		c["client_id"] != nil || c["act"] != nil || c["idjag_user"] != nil {
		t.Fatalf("agent claims %v", c)
	}
	if !strings.HasSuffix(g.iamPaths[0], "/serviceAccounts/"+sa+":generateAccessToken") {
		t.Fatal(g.iamPaths)
	}
}

func TestPersonNeverGetsAgentDefault(t *testing.T) {
	g := &google{}
	b := setup(t, Config{ServiceAccount: sa}, g)
	for name, params := range map[string]map[string]string{
		"no params":                                    {},
		"only the agents' param":                       {"gcp_service_account": sa},
		"both service account params":                  {"gcp_service_account": sa, "gcp_person_service_account": personSA},
		"federated opt-in on an impersonating backend": {"gcp_person_federated_token": "true"},
		"invalid person service account":               {"gcp_person_service_account": "me@gmail.com"},
	} {
		r := personReq()
		r.Params = params
		if _, err := b.Issue(context.Background(), r); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Params for people on an agent's request are refused, not ignored.
	r := req()
	r.Params = map[string]string{"gcp_person_service_account": personSA}
	if _, err := b.Issue(context.Background(), r); err == nil {
		t.Error("a person's service account on an agent policy accepted")
	}
	// A request names exactly one agent or person.
	both := personReq()
	both.Grant, both.Agent, both.Registration = req().Grant, req().Agent, "acme"
	if _, err := b.Issue(context.Background(), both); err == nil {
		t.Error("a request naming an agent and a person accepted")
	}
	if _, err := b.Issue(context.Background(), &backend.Request{TTL: time.Minute, Params: map[string]string{}}); err == nil {
		t.Error("a request naming nobody accepted")
	}
	noClient := personReq()
	noClient.Person.ClientID = ""
	if _, err := b.Issue(context.Background(), noClient); err == nil {
		t.Error("a person request without a client accepted")
	}
	if len(g.stsBodies) != 0 || len(g.iamPaths) != 0 {
		t.Fatal("refused requests must not reach Google")
	}
	// A policy for people works without any default service account.
	plain := setup(t, Config{}, &google{})
	if err := plain.CheckPolicy("p", time.Hour, map[string]string{"gcp_person_service_account": personSA}); err != nil {
		t.Fatal(err)
	}
	if _, err := plain.Issue(context.Background(), personReq()); err != nil {
		t.Fatal(err)
	}
}

func TestPersonFederatedToken(t *testing.T) {
	g := &google{stsLife: 600}
	b := setup(t, Config{ReturnFederatedToken: true}, g)
	if b.PeopleParam() != "gcp_person_federated_token" {
		t.Fatal(b.PeopleParam())
	}
	r := personReq()
	r.Params = map[string]string{"gcp_person_federated_token": "true"}
	tok, err := b.Issue(context.Background(), r)
	if err != nil || tok.AccessToken != "federated-token" || tok.ExpiresIn != 10*time.Minute || len(g.iamPaths) != 0 {
		t.Fatalf("%+v %v", tok, err)
	}
	if c := verify(t, g.ks, g.stsBodies[0]["subjectToken"]); c["sub"] != "person@corp:alice" || c["exp"].(float64)-c["iat"].(float64) != 600 {
		t.Fatalf("claims %v", c)
	}
	for name, params := range map[string]map[string]string{
		"no opt-in":                    {},
		"opt-in not true":              {"gcp_person_federated_token": "yes"},
		"service account on federated": {"gcp_person_service_account": personSA},
	} {
		r := personReq()
		r.Params = params
		if _, err := b.Issue(context.Background(), r); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Lifetime caps as for agents.
	if err := b.CheckPolicy("p", 2*time.Hour, map[string]string{"gcp_person_federated_token": "true"}); err == nil {
		t.Fatal("a person's federated token beyond 1h accepted")
	}
	g2 := &google{stsLife: 3600}
	b2 := setup(t, Config{ReturnFederatedToken: true}, g2)
	if _, err := b2.Issue(context.Background(), r); err == nil {
		t.Fatal("a federated token outliving the policy must be refused")
	}
}

func TestPersonLifetimeCaps(t *testing.T) {
	ks, _ := signing.Generate("ES256")
	plain, _ := New("gcp", Config{WorkloadIdentityProvider: provider}, "https://wag.example.com", ks)
	p := map[string]string{"gcp_person_service_account": personSA}
	if err := plain.CheckPolicy("p", 2*time.Hour, p); err == nil {
		t.Fatal("over 1h needs allow_lifetime_extension")
	}
	ext, _ := New("gcp", Config{WorkloadIdentityProvider: provider, AllowLifetimeExtension: true}, "https://wag.example.com", ks)
	if err := ext.CheckPolicy("p", 2*time.Hour, p); err != nil {
		t.Fatal(err)
	}
	if err := ext.CheckPolicy("p", 13*time.Hour, p); err == nil {
		t.Fatal("accepted 13h")
	}
	g := &google{iamExpires: 2 * time.Hour}
	b := setup(t, Config{}, g)
	if _, err := b.Issue(context.Background(), personReq()); err == nil {
		t.Fatal("a token outliving the requested lifetime must be refused")
	}
}

func TestPersonSubjectLength(t *testing.T) {
	long := personReq()
	long.Person.IdentityProvider = strings.Repeat("i", 64)
	long.Person.User = strings.Repeat("u", 60)
	if n := len(PersonSubject(long.Person)); n <= 127 {
		t.Fatalf("test subject is %d bytes", n)
	}
	g := &google{}
	b := setup(t, Config{}, g)
	if _, err := b.Issue(context.Background(), long); err == nil || !strings.Contains(err.Error(), "google_subject_claim") || len(g.stsBodies) != 0 {
		t.Fatalf("a person subject beyond 127 bytes must be refused before calling Google: %v", err)
	}
	// Exactly 127 bytes is fine.
	edge := personReq()
	edge.Person.User = strings.Repeat("u", 127-len("person@corp:"))
	if _, err := b.Issue(context.Background(), edge); err != nil {
		t.Fatal(err)
	}
	gh := &google{}
	bh := setup(t, Config{GoogleSubjectClaim: "wag_subject_hash"}, gh)
	if _, err := bh.Issue(context.Background(), long); err != nil {
		t.Fatal(err)
	}
	c := verify(t, gh.ks, gh.stsBodies[0]["subjectToken"])
	h, _ := c["wag_subject_hash"].(string)
	if len(h) != 32 || c["sub"] != PersonSubject(long.Person) {
		t.Fatalf("claims %v", c)
	}
}

func TestPersonSubjectsDoNotCollide(t *testing.T) {
	// An agent subject is "<registration>:<sub>"; registrations cannot
	// contain '@', so no agent subject starts with "person@".
	a := req()
	a.Registration, a.Agent.Subject = "person", "corp:alice"
	if as, _ := backend.AgentSubject(a); as == PersonSubject(personReq().Person) {
		t.Fatal("collision")
	}
	if PersonSubject(&backend.Person{IdentityProvider: "a.b", User: "c"}) == PersonSubject(&backend.Person{IdentityProvider: "a", User: "b.c"}) {
		t.Fatal("people collide")
	}
}

func TestPersonRefusals(t *testing.T) {
	g := &google{stsStatus: 403}
	b := setup(t, Config{}, g)
	_, err := b.Issue(context.Background(), personReq())
	var be *backend.Error
	if !errors.As(err, &be) || !be.Refused {
		t.Fatalf("sts refusal (attribute condition): %v", err)
	}
	g2 := &google{iamStatus: 403}
	b2 := setup(t, Config{}, g2)
	_, err = b2.Issue(context.Background(), personReq())
	if !errors.As(err, &be) || !be.Refused || strings.Contains(err.Error(), "federated-token") {
		t.Fatalf("iam refusal: %v", err)
	}
}

func TestPersonParamValidation(t *testing.T) {
	ks, _ := signing.Generate("ES256")
	imp, _ := New("gcp", Config{WorkloadIdentityProvider: provider, ServiceAccount: sa}, "https://wag.example.com", ks)
	fed, _ := New("gcp", Config{WorkloadIdentityProvider: provider, ReturnFederatedToken: true}, "https://wag.example.com", ks)
	for _, tc := range []struct {
		b  *Backend
		p  map[string]string
		ok bool
	}{
		{imp, map[string]string{"gcp_person_service_account": personSA}, true},
		{imp, map[string]string{"gcp_person_service_account": personSA, "gcp_scopes": "https://www.googleapis.com/auth/devstorage.read_only"}, true},
		{imp, map[string]string{"gcp_person_service_account": personSA, "gcp_service_account": sa}, false},
		{imp, map[string]string{"gcp_person_service_account": "x"}, false},
		{imp, map[string]string{"gcp_person_federated_token": "true"}, false},
		{fed, map[string]string{"gcp_person_federated_token": "true"}, true},
		{fed, map[string]string{"gcp_person_federated_token": "false"}, false},
		{fed, map[string]string{"gcp_person_service_account": personSA}, false},
		{fed, map[string]string{"gcp_person_federated_token": "true", "gcp_scopes": "https://www.googleapis.com/auth/bigquery.readonly"}, false},
	} {
		if err := tc.b.CheckPolicy("p", time.Hour, tc.p); (err == nil) != tc.ok {
			t.Errorf("%v on federated=%v: %v", tc.p, tc.b.ReturnsFederatedToken(), err)
		}
	}
}

func TestAgentHelpersRefusePeople(t *testing.T) {
	r := personReq()
	if _, err := backend.AgentSubject(r); !errors.Is(err, backend.ErrNotAgent) {
		t.Fatal(err)
	}
	if _, err := backend.AgentClaims(r); !errors.Is(err, backend.ErrNotAgent) {
		t.Fatal(err)
	}
	both := personReq()
	both.Grant = req().Grant
	if _, err := backend.AgentClaims(both); !errors.Is(err, backend.ErrNotAgent) {
		t.Fatal("a request with a person is not an agent's, even with a grant")
	}
	if _, err := backend.AgentClaims(req()); err != nil {
		t.Fatal(err)
	}
}

func TestPrincipalForAudit(t *testing.T) {
	pool := "projects/123456/locations/global/workloadIdentityPools/agents"
	b := setup(t, Config{}, &google{})
	tok, err := b.Issue(context.Background(), personReq())
	if err != nil || tok.Principal != "serviceAccount:"+personSA+" via principal://iam.googleapis.com/"+pool+"/subject/person@corp:alice" {
		t.Fatalf("%v %q", err, tok.Principal)
	}
	hb := setup(t, Config{GoogleSubjectClaim: "wag_subject_hash"}, &google{})
	tok, _ = hb.Issue(context.Background(), personReq())
	if tok.Principal != "serviceAccount:"+personSA+" via principal://iam.googleapis.com/"+pool+"/subject/"+subjectHash("person@corp:alice") {
		t.Fatalf("hash mode %q", tok.Principal)
	}
	fb := setup(t, Config{ReturnFederatedToken: true}, &google{stsLife: 600})
	r := personReq()
	r.Params = map[string]string{"gcp_person_federated_token": "true"}
	tok, _ = fb.Issue(context.Background(), r)
	if tok.Principal != "principal://iam.googleapis.com/"+pool+"/subject/person@corp:alice" || strings.Contains(tok.Principal, "federated-token") {
		t.Fatalf("federated %q", tok.Principal)
	}
}

func TestCheckPersonSubject(t *testing.T) {
	ks, _ := signing.Generate("ES256")
	b, _ := New("gcp", Config{WorkloadIdentityProvider: provider}, "https://wag.example.com", ks)
	if err := b.CheckPersonSubject("corp", strings.Repeat("u", 127-len("person@corp:"))); err != nil {
		t.Fatal(err)
	}
	if err := b.CheckPersonSubject("corp", strings.Repeat("u", 128-len("person@corp:"))); err == nil {
		t.Fatal("128 bytes accepted")
	}
	h, _ := New("gcp", Config{WorkloadIdentityProvider: provider, GoogleSubjectClaim: "wag_subject_hash"}, "https://wag.example.com", ks)
	if err := h.CheckPersonSubject(strings.Repeat("i", 64), strings.Repeat("u", 64)); err != nil {
		t.Fatal("hash mode takes any length:", err)
	}
}

func TestPersonParamConfigGaps(t *testing.T) {
	ks, _ := signing.Generate("ES256")
	fed, _ := New("gcp", Config{WorkloadIdentityProvider: provider, ReturnFederatedToken: true}, "https://wag.example.com", ks)
	for _, p := range []map[string]string{
		{"gcp_person_federated_token": "false"},
		{"gcp_person_federated_token": ""},
		{"gcp_person_federated_token": "True"},
		{"gcp_person_federated_token": "true", "gcp_scopes": "https://www.googleapis.com/auth/cloud-platform"},
	} {
		if err := fed.CheckPolicy("p", time.Hour, p); err == nil {
			t.Errorf("accepted %v", p)
		}
	}
	r := personReq()
	r.Params = map[string]string{"gcp_person_federated_token": "true", "gcp_scopes": "https://www.googleapis.com/auth/bigquery.readonly"}
	g := &google{stsLife: 600}
	b := setup(t, Config{ReturnFederatedToken: true}, g)
	if _, err := b.Issue(context.Background(), r); err == nil || len(g.stsBodies) != 0 {
		t.Fatal("gcp_scopes for people on a federated backend accepted")
	}
}
