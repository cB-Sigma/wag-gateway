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
		cfg.STSEndpoint, cfg.AllowHTTP = srv.URL, true // a local fake STS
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
		f.Get("RoleSessionName") != mustSessionName(t, r) || f.Get("Policy") == "" ||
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
	if fmt.Sprint(c[rolesClaim]) != "["+role+"]" || c[durationClaim] != float64(900) || c[sessionNameClaim] != f.Get("RoleSessionName") {
		t.Fatalf("role binding claims: %v %v", c[rolesClaim], c[durationClaim])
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
	r.TTL = 20 * time.Minute
	r.Params["aws_role_arn"] = "arn:aws:iam::123456789012:role/narrow"
	tok, err := b.Issue(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	c := claims(t, ks, tok.AccessToken)
	if c["aud"] != "my-client" || tok.ExpiresIn != 5*time.Minute || tok.IssuedTokenType != tokenTypeJWT {
		t.Fatalf("token %+v claims %v", tok, c)
	}
	if life := c["exp"].(float64) - c["iat"].(float64); life != 300 {
		t.Fatalf("lifetime %v", life)
	}
	// The agent calls STS itself: the token must name the one role and cap the session.
	if fmt.Sprint(c[rolesClaim]) != "[arn:aws:iam::123456789012:role/narrow]" || c[durationClaim] != float64(1200) {
		t.Fatalf("binding claims %v %v", c[rolesClaim], c[durationClaim])
	}
	for _, k := range []string{"aws_session_policy", "aws_policy_arns"} {
		if err := b.CheckPolicy("p", time.Hour, map[string]string{k: `{"Version":"2012-10-17","Statement":[]}`}); err == nil {
			t.Errorf("%s accepted in web_identity_token mode, where it cannot be enforced", k)
		}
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
		{403, "IDPRejectedClaim", func(e *backend.Error) bool { return e.Refused }},
		{400, "IDPCommunicationError", func(e *backend.Error) bool { return e.Temporary }},
		{400, "InvalidIdentityToken", nil}, // the gateway's token or the provider's setup: server_error
		{400, "ValidationError", nil},
		{503, "ServiceUnavailable", func(e *backend.Error) bool { return e.Temporary }},
	}
	for _, c := range cases {
		body := fmt.Sprintf(`<ErrorResponse><Error><Type>Sender</Type><Code>%s</Code><Message>no</Message></Error></ErrorResponse>`, c.code)
		srv, _ := fakeSTS(t, c.status, body)
		b, _ := newBackend(t, Config{RoleARN: role}, srv)
		_, err := b.Issue(context.Background(), req())
		var be *backend.Error
		if c.check == nil {
			if err == nil || errors.As(err, &be) {
				t.Errorf("%s: want a plain server error, got %v", c.code, err)
			}
			continue
		}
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
		{time.Hour, map[string]string{"role_arn": role}}, // typo of a param: must not fall back to the default role
		{time.Hour, map[string]string{"aws_session_policy": "[]"}},
		{time.Hour, map[string]string{"aws_policy_arns": ""}}, // an unset template variable must not mean "no restriction"
	}
	for i, c := range bad {
		if err := b.CheckPolicy("p", c.ttl, c.params); err == nil {
			t.Errorf("case %d accepted", i)
		}
	}
	if err := b.CheckPolicy("p", time.Hour, map[string]string{"aws_role_arn": role}); err != nil {
		t.Fatal(err)
	}
	noRole, _ := newBackend(t, Config{}, nil)
	if err := noRole.CheckPolicy("p", time.Hour, nil); err == nil {
		t.Fatal("a policy without any role must be refused")
	}
	wit, _ := newBackend(t, Config{RoleARN: role, Output: OutputWebIdentityToken}, nil)
	if err := wit.CheckPolicy("p", 2*time.Minute, nil); err == nil {
		t.Fatal("sessions made with a web identity token last at least 15m too")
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
		{SessionTags: []string{"subject"}},
		{SessionTags: []string{"user", "policy", "user"}},   // duplicates would repeat transitive_tag_keys
		{STSEndpoint: "https://sts.attacker.example"},       // not AWS: tokens sent there would be exchangeable
		{STSEndpoint: "https://my-bucket.s3.amazonaws.com"}, // AWS, but not STS: customer-controlled
		{STSEndpoint: "https://abc.execute-api.us-east-1.amazonaws.com"},
		{STSEndpoint: "https://sts.s3.amazonaws.com"}, // an S3 bucket named sts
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
	for _, ok := range []string{"https://sts.amazonaws.com", "https://sts.us-gov-west-1.amazonaws.com", "https://sts-fips.us-east-1.amazonaws.com",
		"https://sts.eu-west-1.api.aws", "https://sts.cn-north-1.amazonaws.com.cn",
		"https://vpce-0123456789abcdef0-abcd1234.sts.eu-west-1.vpce.amazonaws.com"} {
		if _, err := New("aws", Config{STSEndpoint: ok}, "https://wag.example.com", ks); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
}

func TestSessionName(t *testing.T) {
	r := req()
	n := mustSessionName(t, r)
	if !strings.HasPrefix(n, "acme@agent_011.") || len(n) != len("acme@agent_011.")+16 {
		t.Fatal(n)
	}
	// Different subjects never share a name, whatever their agent_id or registration length.
	seen := map[string]string{} // name -> agent
	for _, reg := range []string{"acme", strings.Repeat("r", 64)} {
		for _, sub := range []string{"a", "b", "victim"} {
			for _, id := range []string{"", "agent_1", "agent with spaces", strings.Repeat("x", 80)} {
				r := req()
				r.Registration, r.Agent.Subject, r.Grant.AgentID = reg, sub, id
				n := mustSessionName(t, r)
				key := reg + "|" + sub
				if len(n) > 64 || len(n) < 2 || sessionChar.MatchString(n) {
					t.Fatalf("invalid session name %q", n)
				}
				if other, ok := seen[n]; ok && other != key {
					t.Fatalf("agents %s and %s share %q", other, key, n)
				}
				seen[n] = key
			}
		}
	}
	a, b := req(), req()
	b.Agent.Subject = "other"
	if mustSessionName(t, a) == mustSessionName(t, b) {
		t.Fatal("two agents with the same agent_id share a session name")
	}
}

func TestSessionTagsFailClosed(t *testing.T) {
	b, _ := newBackend(t, Config{RoleARN: role, SessionTags: []string{"workspace"}}, nil)
	r := req()
	r.Grant.Workspace = "ws!"
	if _, err := b.webIdentityToken(r, role, time.Minute); err == nil {
		t.Fatal("a workspace AWS cannot carry must be refused, not rewritten")
	}
	r.Grant.Workspace = strings.Repeat("é", 257)
	if _, err := b.webIdentityToken(r, role, time.Minute); err == nil {
		t.Fatal("over 256 characters must be refused")
	}
	r.Grant.Workspace = strings.Repeat("é", 256)
	if _, err := b.webIdentityToken(r, role, time.Minute); err != nil {
		t.Fatalf("256 characters are allowed: %v", err)
	}
}

func TestExpiresInClampedToRequest(t *testing.T) {
	// STS's clock 30s ahead: report the requested duration, not more.
	srv, _ := fakeSTS(t, 200, okBody(time.Now().Add(15*time.Minute+30*time.Second)))
	b, _ := newBackend(t, Config{RoleARN: role}, srv)
	tok, err := b.Issue(context.Background(), req())
	if err != nil || tok.ExpiresIn != 15*time.Minute {
		t.Fatalf("%v %v", tok, err)
	}
}

func TestChinaRegionEndpoint(t *testing.T) {
	ks, _ := signing.Generate("ES256")
	b, err := New("aws", Config{Region: "cn-north-1"}, "https://wag.example.com", ks)
	if err != nil || b.cfg.STSEndpoint != "https://sts.cn-north-1.amazonaws.com.cn" {
		t.Fatal(b.cfg.STSEndpoint, err)
	}
}

func mustSessionName(t *testing.T, r *backend.Request) string {
	t.Helper()
	n, err := SessionName(r)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

const peopleRole = "arn:aws:iam::123456789012:role/people"

func personReq() *backend.Request {
	return &backend.Request{
		Person: &backend.Person{User: "alice", IdentityProvider: "corp", Issuer: "https://idp.example.com", Subject: "00u-alice",
			ClientID: "desk-agent"},
		Policy: "people-aws", Resource: "https://aws.example", TTL: 20 * time.Minute,
		Params: map[string]string{"aws_role_arn": peopleRole},
	}
}

func TestPersonCredentials(t *testing.T) {
	srv, got := fakeSTS(t, 200, okBody(time.Now().Add(20*time.Minute)))
	b, ks := newBackend(t, Config{RoleARN: role,
		SessionTags: []string{"user", "client", "identity_provider", "policy", "workspace", "agent_id"}}, srv)
	if !b.SupportsPeople() || b.PeopleParam() != "aws_role_arn" || !backend.SupportsPeople(b) {
		t.Fatal("the aws backend serves people and needs params.aws_role_arn for them")
	}
	r := personReq()
	tok, err := b.Issue(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	f := (*got)[0]
	if f.Get("RoleArn") != peopleRole || f.Get("DurationSeconds") != "1200" || f.Get("RoleSessionName") != mustSessionName(t, r) ||
		!strings.HasPrefix(f.Get("RoleSessionName"), "alice+desk-agent.") {
		t.Fatalf("STS request: %v", f)
	}
	c := claims(t, ks, f.Get("WebIdentityToken"))
	act, _ := c["act"].(map[string]any)
	if c["sub"] != "person@corp:alice" || c["iss"] != "https://wag.example.com" || c["aud"] != "sts.amazonaws.com" ||
		c["subject_type"] != "person" || c["client_id"] != "desk-agent" || act["sub"] != "desk-agent" ||
		c[sourceIdentityClaim] != "alice" || c["idjag_user"] != "alice" || c["idjag_identity_provider"] != "corp" ||
		c["idjag_iss"] != "https://idp.example.com" || c["idjag_sub"] != "00u-alice" || c["idjag_policy"] != "people-aws" ||
		c["idjag_resource"] != "https://aws.example" {
		t.Fatalf("claims: %v", c)
	}
	for k := range c {
		if strings.HasPrefix(k, "wag_") {
			t.Errorf("a person's token carries agent claim %s", k)
		}
	}
	if fmt.Sprint(c[rolesClaim]) != "["+peopleRole+"]" || c[durationClaim] != float64(1200) || c[sessionNameClaim] != f.Get("RoleSessionName") {
		t.Fatalf("binding claims: %v", c)
	}
	tags := c[tagsClaim].(map[string]any)["principal_tags"].(map[string]any)
	if len(tags) != 4 || fmt.Sprint(tags["wag_user"]) != "[alice]" || fmt.Sprint(tags["wag_client"]) != "[desk-agent]" ||
		fmt.Sprint(tags["wag_identity_provider"]) != "[corp]" || fmt.Sprint(tags["wag_policy"]) != "[people-aws]" {
		t.Fatalf("tags: %v", tags)
	}
	if tok.Extra["aws_role_arn"] != peopleRole || tok.ExpiresIn > 20*time.Minute {
		t.Fatalf("token: %+v", tok)
	}

	// An agent's token is unchanged: no person claims, no source identity,
	// and person-only tags are left out.
	ar := req()
	ar.TTL = 20 * time.Minute
	if _, err := b.Issue(context.Background(), ar); err != nil {
		t.Fatal(err)
	}
	ac := claims(t, ks, (*got)[1].Get("WebIdentityToken"))
	if ac["sub"] != "acme:wimse://wip/agent/agent_011" || ac["subject_type"] != nil || ac[sourceIdentityClaim] != nil || ac["act"] != nil {
		t.Fatalf("agent claims: %v", ac)
	}
	atags := ac[tagsClaim].(map[string]any)["principal_tags"].(map[string]any)
	if atags["wag_user"] != nil || atags["wag_client"] != nil || fmt.Sprint(atags["wag_workspace"]) != "[wrkspc_1]" {
		t.Fatalf("agent tags: %v", atags)
	}
}

func TestPersonNeverGetsDefaultRole(t *testing.T) {
	srv, got := fakeSTS(t, 200, okBody(time.Now().Add(20*time.Minute)))
	b, _ := newBackend(t, Config{RoleARN: role}, srv)
	r := personReq()
	r.Params = map[string]string{}
	if _, err := b.Issue(context.Background(), r); err == nil || !strings.Contains(err.Error(), "aws_role_arn") {
		t.Fatalf("a person must not fall back to role_arn: %v", err)
	}
	if len(*got) != 0 {
		t.Fatal("STS was called")
	}
}

func TestPersonRequestShape(t *testing.T) {
	srv, got := fakeSTS(t, 200, okBody(time.Now().Add(20*time.Minute)))
	b, _ := newBackend(t, Config{RoleARN: role}, srv)
	both := personReq()
	both.Grant = &wag.Grant{}
	noClient := personReq()
	noClient.Person.ClientID = ""
	noUser := personReq()
	noUser.Person.User = ""
	noIDP := personReq()
	noIDP.Person.IdentityProvider = ""
	badUser := personReq()
	badUser.Person.User = "Alice Smith"
	reqs := map[string]*backend.Request{"agent and person": both, "no client": noClient, "no user": noUser,
		"no identity provider": noIDP, "user AWS cannot carry": badUser}
	for _, sep := range []string{"@", ":", "+"} {
		u := personReq()
		u.Person.User = "al" + sep + "ice"
		reqs["user with "+sep] = u
		i := personReq()
		i.Person.IdentityProvider = "co" + sep + "rp"
		reqs["identity provider with "+sep] = i
	}
	for name, r := range reqs {
		if _, err := b.Issue(context.Background(), r); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if len(*got) != 0 {
		t.Fatal("STS was called")
	}
}

func TestPersonSTSRefusal(t *testing.T) {
	// The role's trust policy refuses this person (sub condition, missing
	// sts:SetSourceIdentity or sts:TagSession): invalid_grant, administrator.
	srv, _ := fakeSTS(t, 403, `<ErrorResponse><Error><Code>AccessDenied</Code><Message>Not authorized</Message></Error></ErrorResponse>`)
	b, _ := newBackend(t, Config{RoleARN: role}, srv)
	_, err := b.Issue(context.Background(), personReq())
	var be *backend.Error
	if !errors.As(err, &be) || !be.Refused {
		t.Fatalf("got %v", err)
	}
}

func TestPersonWebIdentityTokenOutput(t *testing.T) {
	b, ks := newBackend(t, Config{RoleARN: role, Output: OutputWebIdentityToken}, nil)
	r := personReq()
	tok, err := b.Issue(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	c := claims(t, ks, tok.AccessToken)
	if c["sub"] != "person@corp:alice" || c[sourceIdentityClaim] != "alice" || fmt.Sprint(c[rolesClaim]) != "["+peopleRole+"]" ||
		c[sessionNameClaim] != mustSessionName(t, r) || tok.Extra["aws_role_arn"] != peopleRole || tok.ExpiresIn != 5*time.Minute {
		t.Fatalf("token %+v claims %v", tok, c)
	}
}

func TestPersonSessionName(t *testing.T) {
	r := personReq()
	n := mustSessionName(t, r)
	if n != "alice+desk-agent.7d50cc202c698798" { // as in docs/backends/aws.md
		t.Fatal(n)
	}
	r.Person.ClientID = "https://client.example.com/app/client.json"
	if n := mustSessionName(t, r); !strings.HasPrefix(n, "alice+client-example-com-ap.") {
		t.Fatalf("URL client: %q", n)
	}
	// The client part never holds '.', the hash separator: a pattern like
	// alice+desk-agent.* does not match another client that starts with
	// "desk-agent." (the name is still for display, not for conditions).
	r.Person.ClientID = "https://desk-agent.evil.com/app.json"
	if n := mustSessionName(t, r); strings.HasPrefix(n, "alice+desk-agent.") || n != "alice+desk-agent-evil-com-a."+n[len(n)-16:] {
		t.Fatalf("dotted client: %q", n)
	}
	// Two people, or one person through two clients or identity providers,
	// never share a name, however long or odd the parts; and no name is
	// an agent's.
	seen := map[string]string{}
	for _, user := range []string{"a", "alice", "alice2", strings.Repeat("u", 64), strings.Repeat("u", 63) + "v"} {
		for _, idp := range []string{"corp", "other"} {
			for _, client := range []string{"desk-agent", "desk agent", "https://client.example.com/a", "https://client.example.com/b",
				"https://" + strings.Repeat("c", 100) + "/x", "https://" + strings.Repeat("c", 100) + "/y", "ü", "?"} {
				r := personReq()
				r.Person.User, r.Person.IdentityProvider, r.Person.ClientID = user, idp, client
				n := mustSessionName(t, r)
				if len(n) > 64 || len(n) < 2 || sessionChar.MatchString(n) || !strings.Contains(n, "+") {
					t.Fatalf("invalid session name %q", n)
				}
				clientPart := n[strings.Index(n, "+")+1 : len(n)-16]
				if strings.Count(clientPart, ".") > 1 || (clientPart != "" && !strings.HasSuffix(clientPart, ".")) {
					t.Fatalf("client part of %q holds the hash separator", n)
				}
				key := user + "|" + idp + "|" + client
				if other, ok := seen[n]; ok && other != key {
					t.Fatalf("%s and %s share %q", other, key, n)
				}
				seen[n] = key
			}
		}
	}
	if strings.Contains(mustSessionName(t, req()), "+") {
		t.Fatal("an agent's session name looks like a person's")
	}
}

func TestSourceIdentity(t *testing.T) {
	for user, want := range map[string]string{"alice": "alice", "a": "a+", "j.doe_2-x": "j.doe_2-x", strings.Repeat("u", 64): strings.Repeat("u", 64)} {
		got, err := SourceIdentity(&backend.Person{User: user})
		if err != nil || got != want {
			t.Errorf("%q: %q %v", user, got, err)
		}
	}
	for _, user := range []string{"", "alice smith", "alice:x", "ü", strings.Repeat("u", 257)} {
		if got, err := SourceIdentity(&backend.Person{User: user}); err == nil {
			t.Errorf("%q accepted as %q", user, got)
		}
	}
}

func TestPersonTagsFailClosed(t *testing.T) {
	b, _ := newBackend(t, Config{RoleARN: role, SessionTags: []string{"client"}}, nil)
	r := personReq()
	r.Person.ClientID = "https://client.example.com/app?x=1"
	if _, err := b.webIdentityToken(r, peopleRole, time.Minute); err == nil || !strings.Contains(err.Error(), "person's client") {
		t.Fatalf("a client AWS cannot carry must be refused, not rewritten: %v", err)
	}
	r.Person.ClientID = "https://client.example.com/app.json"
	if _, err := b.webIdentityToken(r, peopleRole, time.Minute); err != nil {
		t.Fatal(err)
	}
}

func TestPersonTransitiveTags(t *testing.T) {
	b, ks := newBackend(t, Config{RoleARN: role, SessionTags: []string{"user", "client", "workspace"}, TransitiveTags: true}, nil)
	b.cfg.Output = OutputWebIdentityToken
	tok, err := b.Issue(context.Background(), personReq())
	if err != nil {
		t.Fatal(err)
	}
	tc := claims(t, ks, tok.AccessToken)[tagsClaim].(map[string]any)
	if fmt.Sprint(tc["transitive_tag_keys"]) != "[wag_user wag_client]" || len(tc["principal_tags"].(map[string]any)) != 2 {
		t.Fatalf("tags claim %v", tc)
	}
}

func TestPersonAgentOnlyTags(t *testing.T) {
	// session_tags naming only agents' attributes leave people's tokens
	// without a tags claim (the role then needs no sts:TagSession for them).
	b, ks := newBackend(t, Config{RoleARN: role, Output: OutputWebIdentityToken,
		SessionTags: []string{"workspace", "agent_id", "registration", "tenant"}}, nil)
	tok, err := b.Issue(context.Background(), personReq())
	if err != nil {
		t.Fatal(err)
	}
	if c := claims(t, ks, tok.AccessToken); c[tagsClaim] != nil {
		t.Fatalf("tags for a person: %v", c[tagsClaim])
	}
}

func TestPersonWebIdentityTokenRefusesSessionPolicy(t *testing.T) {
	b, _ := newBackend(t, Config{RoleARN: role, Output: OutputWebIdentityToken}, nil)
	for k, v := range map[string]string{"aws_session_policy": `{"Version":"2012-10-17","Statement":[]}`,
		"aws_policy_arns": "arn:aws:iam::aws:policy/ReadOnlyAccess"} {
		r := personReq()
		r.Params[k] = v
		if _, err := b.Issue(context.Background(), r); err == nil {
			t.Errorf("%s accepted for a person with output: web_identity_token", k)
		}
	}
}
