package aws

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/cB-Sigma/wag-gateway/backend"
	"github.com/cB-Sigma/wag-gateway/signing"
	"github.com/cB-Sigma/wag-gateway/wag"
)

const role = "arn:aws:iam::123456789012:role/agents"

func req() *backend.Request {
	return &backend.Request{Grant: &wag.Grant{Workspace: "wrkspc_1", AgentID: "agent_011"},
		Agent:        wag.AgentKey{Issuer: "https://wip", Subject: "wimse://wip/agent/agent_011", Tenant: "t1"},
		Registration: "acme", Policy: "p", Resource: "https://aws.example", TTL: 15 * time.Minute, Params: map[string]string{}}
}

func claims(t *testing.T, ks *signing.Keyset, tok string) map[string]any {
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
	t.Fatal("token not signed by the gateway")
	return nil
}

// fakeSTS answers AssumeRoleWithWebIdentity like STS's Query API.
func fakeSTS(t *testing.T, status int, body string) (*httptest.Server, *[]url.Values) {
	t.Helper()
	var got []url.Values
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Authorization") != "" {
			t.Errorf("STS call must be an unsigned POST")
		}
		_ = r.ParseForm()
		got = append(got, r.PostForm)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv, &got
}

func okBody(exp time.Time) string {
	return fmt.Sprintf(`<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleWithWebIdentityResult>
    <Credentials><AccessKeyId>ASIAEXAMPLE</AccessKeyId><SecretAccessKey>secret</SecretAccessKey>
      <SessionToken>session-token</SessionToken><Expiration>%s</Expiration></Credentials>
    <SubjectFromWebIdentityToken>acme:wimse://wip/agent/agent_011</SubjectFromWebIdentityToken>
  </AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`, exp.UTC().Format(time.RFC3339))
}

func newBackend(t *testing.T, cfg Config, srv *httptest.Server) (*Backend, *signing.Keyset) {
	t.Helper()
	ks, _ := signing.Generate("ES256")
	if srv != nil {
		cfg.STSEndpoint = srv.URL
	}
	b, err := New("aws", cfg, "https://wag.example.com", ks)
	if err != nil {
		t.Fatal(err)
	}
	if srv != nil {
		b.http.Transport = srv.Client().Transport
	}
	return b, ks
}

func TestCredentials(t *testing.T) {
	srv, got := fakeSTS(t, 200, okBody(time.Now().Add(15*time.Minute)))
	b, ks := newBackend(t, Config{RoleARN: role, SessionTags: []string{"workspace", "agent_id"}}, srv)
	r := req()
	r.Params = map[string]string{"aws_session_policy": `{"Version":"2012-10-17","Statement":[]}`,
		"aws_policy_arns": "arn:aws:iam::aws:policy/ReadOnlyAccess"}
	tok, err := b.Issue(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	f := (*got)[0]
	if f.Get("Action") != "AssumeRoleWithWebIdentity" || f.Get("RoleArn") != role || f.Get("DurationSeconds") != "900" ||
		f.Get("RoleSessionName") != "acme@agent_011" || f.Get("Policy") == "" ||
		f.Get("PolicyArns.member.1.arn") != "arn:aws:iam::aws:policy/ReadOnlyAccess" {
		t.Fatalf("STS request: %v", f)
	}
	c := claims(t, ks, f.Get("WebIdentityToken"))
	if c["iss"] != "https://wag.example.com" || c["sub"] != "acme:wimse://wip/agent/agent_011" || c["aud"] != "sts.amazonaws.com" ||
		c["wag_workspace"] != "wrkspc_1" || c["jti"] == "" {
		t.Fatalf("claims: %v", c)
	}
	if life := c["exp"].(float64) - c["iat"].(float64); life > 300 {
		t.Fatalf("web identity token lives %vs", life)
	}
	tags := c[tagsClaim].(map[string]any)["principal_tags"].(map[string]any)
	if fmt.Sprint(tags["wag_workspace"]) != "[wrkspc_1]" || fmt.Sprint(tags["wag_agent_id"]) != "[agent_011]" {
		t.Fatalf("tags: %v", tags)
	}
	if _, ok := c[tagsClaim].(map[string]any)["transitive_tag_keys"]; ok {
		t.Fatal("tags must not be transitive by default")
	}
	ac := tok.Extra["aws_credentials"].(map[string]any)
	if tok.AccessToken != "session-token" || tok.TokenType != "N_A" || tok.IssuedTokenType != IssuedTokenTypeCredentials ||
		ac["Version"] != 1 || ac["AccessKeyId"] != "ASIAEXAMPLE" || ac["SecretAccessKey"] != "secret" || ac["Expiration"] == "" {
		t.Fatalf("token: %+v", tok)
	}
	if tok.ExpiresIn <= 14*time.Minute || tok.ExpiresIn > 15*time.Minute {
		t.Fatalf("expires in %s", tok.ExpiresIn)
	}
}

func TestPolicyRoleOverridesDefault(t *testing.T) {
	srv, got := fakeSTS(t, 200, okBody(time.Now().Add(20*time.Minute)))
	b, _ := newBackend(t, Config{RoleARN: role}, srv)
	r := req()
	r.TTL = 20 * time.Minute
	r.Params["aws_role_arn"] = "arn:aws:iam::123456789012:role/other"
	if _, err := b.Issue(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if (*got)[0].Get("RoleArn") != "arn:aws:iam::123456789012:role/other" || (*got)[0].Get("DurationSeconds") != "1200" {
		t.Fatalf("request: %v", (*got)[0])
	}
}

func TestCredentialsOutlivingRequestRefused(t *testing.T) {
	srv, _ := fakeSTS(t, 200, okBody(time.Now().Add(2*time.Hour)))
	b, _ := newBackend(t, Config{RoleARN: role}, srv)
	if _, err := b.Issue(context.Background(), req()); err == nil {
		t.Fatal("credentials outliving the requested duration must be refused")
	}
}

func TestWebIdentityTokenOutput(t *testing.T) {
	b, ks := newBackend(t, Config{RoleARN: role, Output: OutputWebIdentityToken, Audience: "my-client"}, nil)
	r := req()
	r.TTL = 2 * time.Minute
	tok, err := b.Issue(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	c := claims(t, ks, tok.AccessToken)
	if c["aud"] != "my-client" || tok.ExpiresIn != 2*time.Minute || tok.IssuedTokenType != tokenTypeJWT || tok.Extra["aws_role_arn"] != role {
		t.Fatalf("token %+v claims %v", tok, c)
	}
	if life := c["exp"].(float64) - c["iat"].(float64); life != 120 {
		t.Fatalf("lifetime %v", life)
	}
	if got := b.ReservedAudiences(); len(got) != 1 || got[0] != "my-client" {
		t.Fatalf("reserved %v", got)
	}
}

func TestSTSErrors(t *testing.T) {
	cases := []struct {
		status int
		code   string
		check  func(*backend.Error) bool
	}{
		{403, "AccessDenied", func(e *backend.Error) bool { return e.Refused }},
		{400, "InvalidIdentityToken", func(e *backend.Error) bool { return e.Refused }},
		{400, "IDPCommunicationError", func(e *backend.Error) bool { return e.Temporary }},
		{503, "ServiceUnavailable", func(e *backend.Error) bool { return e.Temporary }},
	}
	for _, c := range cases {
		body := fmt.Sprintf(`<ErrorResponse><Error><Type>Sender</Type><Code>%s</Code><Message>no</Message></Error></ErrorResponse>`, c.code)
		srv, _ := fakeSTS(t, c.status, body)
		b, _ := newBackend(t, Config{RoleARN: role}, srv)
		_, err := b.Issue(context.Background(), req())
		var be *backend.Error
		if !errors.As(err, &be) || !c.check(be) {
			t.Errorf("%s: got %v", c.code, err)
		}
		if strings.Contains(fmt.Sprint(err), "eyJ") {
			t.Errorf("%s: error must not contain the token", c.code)
		}
	}
}

func TestIncompleteResponseRefused(t *testing.T) {
	srv, _ := fakeSTS(t, 200, `<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials>
	<AccessKeyId>A</AccessKeyId></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`)
	b, _ := newBackend(t, Config{RoleARN: role}, srv)
	if _, err := b.Issue(context.Background(), req()); err == nil {
		t.Fatal("incomplete credentials must be refused")
	}
}

func TestCheckPolicy(t *testing.T) {
	b, _ := newBackend(t, Config{RoleARN: role}, nil)
	bad := []struct {
		ttl    time.Duration
		params map[string]string
	}{
		{10 * time.Minute, nil}, // below STS's 15m minimum
		{13 * time.Hour, nil},
		{time.Hour, map[string]string{"aws_role_arn": "arn:aws:iam::1:role/x"}},
		{time.Hour, map[string]string{"aws_session_policy": "{not json"}},
		{time.Hour, map[string]string{"aws_session_policy": `{"a":"` + strings.Repeat("x", 3000) + `"}`}},
		{time.Hour, map[string]string{"aws_policy_arns": "arn:aws:iam::aws:policy/A,nope"}},
		{time.Hour, map[string]string{"aws_roel_arn": role}},
	}
	for i, c := range bad {
		if err := b.CheckPolicy("p", c.ttl, c.params); err == nil {
			t.Errorf("case %d accepted", i)
		}
	}
	if err := b.CheckPolicy("p", time.Hour, map[string]string{"aws_role_arn": role, "other": "x"}); err != nil {
		t.Fatal(err)
	}
	noRole, _ := newBackend(t, Config{}, nil)
	if err := noRole.CheckPolicy("p", time.Hour, nil); err == nil {
		t.Fatal("a policy without any role must be refused")
	}
	wit, _ := newBackend(t, Config{RoleARN: role, Output: OutputWebIdentityToken}, nil)
	if err := wit.CheckPolicy("p", 2*time.Minute, nil); err != nil {
		t.Fatalf("web identity tokens may be short: %v", err)
	}
}

func TestNewValidation(t *testing.T) {
	ks, _ := signing.Generate("ES256")
	for _, c := range []Config{
		{STSEndpoint: "http://sts.example"},
		{STSEndpoint: "https://user:pw@sts.example"},
		{Region: "Mars"},
		{RoleARN: "role"},
		{Output: "both"},
		{SessionTags: []string{"email"}},
	} {
		if _, err := New("aws", c, "https://wag.example.com", ks); err == nil {
			t.Errorf("accepted %+v", c)
		}
	}
	b, err := New("aws", Config{Region: "eu-west-1"}, "https://wag.example.com", ks)
	if err != nil || b.cfg.STSEndpoint != "https://sts.eu-west-1.amazonaws.com" || b.cfg.Audience != "sts.amazonaws.com" {
		t.Fatalf("defaults: %+v %v", b, err)
	}
	if _, err := New("aws", Config{STSEndpoint: "http://moto:5000", AllowHTTP: true}, "http://localhost:8080", ks); err != nil {
		t.Fatal(err)
	}
}

func TestSessionName(t *testing.T) {
	r := req()
	if n := SessionName(r); n != "acme@agent_011" {
		t.Fatal(n)
	}
	r.Grant.AgentID = "agent with spaces"
	if n := SessionName(r); !strings.HasPrefix(n, "acme@") || len(n) != len("acme@")+16 {
		t.Fatal(n)
	}
	r.Registration = strings.Repeat("r", 80)
	if n := SessionName(r); len(n) != 64 {
		t.Fatal(len(n))
	}
}

func TestEdDSAKeyRefused(t *testing.T) {
	ks, _ := signing.Generate("EdDSA")
	if _, err := New("aws", Config{RoleARN: role}, "https://wag.example.com", ks); err == nil {
		t.Fatal("STS does not accept EdDSA; the backend must refuse the configuration")
	}
}
