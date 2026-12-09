package e2e

import (
	"context"
	"encoding/base64"
	"encoding/json"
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
)

const (
	awsPeople     = "https://aws.example.test/people"
	awsPeopleRole = "arn:aws:iam::123456789012:role/people"
)

// recordingSTS answers AssumeRoleWithWebIdentity and keeps each request.
// Like moto, it does not evaluate a trust policy: the test checks what the
// gateway sends, which is what a real trust policy would condition on.
func recordingSTS(t *testing.T) (*httptest.Server, func() []url.Values) {
	t.Helper()
	var mu sync.Mutex
	var got []url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		mu.Lock()
		got = append(got, r.PostForm)
		mu.Unlock()
		exp := time.Now().Add(15 * time.Minute).UTC().Format(time.RFC3339)
		_, _ = w.Write([]byte(`<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials>
<AccessKeyId>ASIAEXAMPLE</AccessKeyId><SecretAccessKey>secret</SecretAccessKey><SessionToken>session</SessionToken>
<Expiration>` + exp + `</Expiration></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`))
	}))
	t.Cleanup(srv.Close)
	return srv, func() []url.Values { mu.Lock(); defer mu.Unlock(); return append([]url.Values(nil), got...) }
}

func jwtPayload(t *testing.T, tok string) map[string]any {
	t.Helper()
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWS: %q", tok)
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var c map[string]any
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

func awsPeopleYAML(stsURL string) (policy, tail string) {
	policy = `
  - name: people-aws
    identity_provider: corp
    match:
      users: [alice]
      clients: [` + secretID + `]
    resources: [` + awsPeople + `]
    backend: aws
    token_ttl: 15m
    params:
      aws_role_arn: ` + awsPeopleRole + `
  - name: agents-aws
    issuer: acme
    match: {workspace: [wrkspc_1]}
    resources: [https://aws.example.test/agents]
    backend: aws
    token_ttl: 15m`
	tail = `max_token_ttl: 15m
backends:
  - name: default
    type: jwt
  - name: aws
    type: aws
    config:
      sts_endpoint: ` + stsURL + `
      role_arn: arn:aws:iam::123456789012:role/agents
      session_tags: [user, client, policy, workspace]
`
	return policy, tail
}

func TestIDJAGAWSPerson(t *testing.T) {
	sts, got := recordingSTS(t)
	pol, tail := awsPeopleYAML(sts.URL)
	e := setupIDJAG(t, pol, tail)

	grant := e.idjag("00u-alice", secretID, map[string]any{"resource": awsPeople})
	status, body, _ := e.postAs(secretID, secret, form(grant, "resource", awsPeople))
	if status != 200 {
		t.Fatalf("status %d %v", status, body)
	}
	if body["issued_token_type"] != "urn:wag-gateway:token-type:aws-credentials" || body["aws_role_arn"] != awsPeopleRole ||
		body["expires_in"].(float64) > 900 {
		t.Fatalf("response %v", body)
	}
	reqs := got()
	if len(reqs) != 1 {
		t.Fatalf("STS calls: %d", len(reqs))
	}
	f := reqs[0]
	if f.Get("RoleArn") != awsPeopleRole || f.Get("DurationSeconds") != "900" ||
		!strings.HasPrefix(f.Get("RoleSessionName"), "alice+"+secretID+".") {
		t.Fatalf("STS request %v", f)
	}
	c := jwtPayload(t, f.Get("WebIdentityToken"))
	act, _ := c["act"].(map[string]any)
	if c["iss"] != gwIssuer || c["sub"] != "person@corp:alice" || c["aud"] != "sts.amazonaws.com" || c["subject_type"] != "person" ||
		c["client_id"] != secretID || act["sub"] != secretID || c["https://aws.amazon.com/source_identity"] != "alice" ||
		c["idjag_sub"] != "00u-alice" || c["https://aws.amazon.com/role_session_name"] != f.Get("RoleSessionName") {
		t.Fatalf("web identity token claims %v", c)
	}
	tags := c["https://aws.amazon.com/tags"].(map[string]any)["principal_tags"].(map[string]any)
	if len(tags) != 3 || tags["wag_user"].([]any)[0] != "alice" || tags["wag_client"].([]any)[0] != secretID ||
		tags["wag_policy"].([]any)[0] != "people-aws" {
		t.Fatalf("tags %v", tags)
	}

	// Agents on the same backend keep their subject, default role and tags.
	status, body, _ = e.post(form(e.grant(nil), "resource", "https://aws.example.test/agents"))
	if status != 200 {
		t.Fatalf("agent: status %d %v", status, body)
	}
	a := got()[1]
	ac := jwtPayload(t, a.Get("WebIdentityToken"))
	if a.Get("RoleArn") != "arn:aws:iam::123456789012:role/agents" || ac["sub"] != "acme:"+sub || ac["subject_type"] != nil ||
		ac["https://aws.amazon.com/source_identity"] != nil {
		t.Fatalf("agent request %v claims %v", a, ac)
	}
}

func TestIDJAGAWSConfigErrors(t *testing.T) {
	idp, _ := mockissuer.New(idpIss, nil)
	cl, _ := mockissuer.New(keyClient, nil)
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "idp.jwks"), idp.JWKS(), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "client.jwks"), cl.JWKS(), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "secret"), []byte(secret), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "wip.jwks"), idp.JWKS(), 0o600)
	t.Setenv("IDP_JWKS", filepath.Join(dir, "idp.jwks"))
	t.Setenv("CLIENT_JWKS", filepath.Join(dir, "client.jwks"))
	t.Setenv("CLIENT_SECRET", filepath.Join(dir, "secret"))
	t.Setenv("WIP_JWKS", filepath.Join(dir, "wip.jwks"))
	base := "issuer: " + gwIssuer + "\ninsecure_dev: true\nsigning:\n  generate: true\nissuers:\n  - name: acme\n    issuer: " + wipIss +
		"\n    keys:\n      jwks_file: ${WIP_JWKS}\npolicies:\n  - name: triage\n    issuer: acme\n    match:\n      workspace: [w]\n    resources: [" + mcp + "]\n"
	pol, tail := awsPeopleYAML("http://127.0.0.1:1")
	valid := base + idjagYAML(pol) + tail
	for name, tc := range map[string]struct{ yml, want string }{
		"people policy without aws_role_arn": {strings.Replace(valid, "    params:\n      aws_role_arn: "+awsPeopleRole+"\n", "", 1),
			"must set params.aws_role_arn"},
		// "person@..." can never be "<registration>:<sub>": no name is reserved.
		"issuer named person": {strings.ReplaceAll(strings.Replace(valid, "  - name: acme\n", "  - name: person\n", 1), "issuer: acme\n", "issuer: person\n"), ""},
		"valid configuration": {valid, ""},
		// People and agents never share a role (compared case-insensitively).
		// Even with no agent policy on it: role_arn is the agents' role.
		"people role is the backend's role_arn": {strings.Replace(strings.Replace(valid, "aws_role_arn: "+awsPeopleRole, "aws_role_arn: arn:aws:iam::123456789012:role/AGENTS", 1),
			"    resources: [https://aws.example.test/agents]\n    backend: aws\n    token_ttl: 15m",
			"    resources: [https://aws.example.test/agents]\n    backend: aws\n    token_ttl: 15m\n    params:\n      aws_role_arn: arn:aws:iam::123456789012:role/other-agents", 1),
			"also the role_arn of backend aws"},
		// The same role by another path: role names are unique per account.
		"people role is the backend's role by another path": {strings.Replace(valid, "aws_role_arn: "+awsPeopleRole, "aws_role_arn: arn:aws:iam::123456789012:role/x/agents", 1),
			"which is also the"},
		"people role is an agent policy's role": {strings.Replace(valid, "    resources: [https://aws.example.test/agents]\n    backend: aws\n    token_ttl: 15m",
			"    resources: [https://aws.example.test/agents]\n    backend: aws\n    token_ttl: 15m\n    params:\n      aws_role_arn: "+strings.ToUpper(awsPeopleRole[:20])+awsPeopleRole[20:], 1),
			"also the agent policy agents-aws"},
	} {
		t.Run(name, func(t *testing.T) {
			f, err := config.Parse([]byte(tc.yml))
			if err == nil {
				var rt *config.Runtime
				rt, err = config.Build(context.Background(), f, slog.New(slog.NewTextHandler(io.Discard, nil)))
				if err == nil {
					rt.Close()
				}
			}
			if tc.want == "" {
				if err != nil {
					t.Fatalf("the valid configuration: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v; want %q", err, tc.want)
			}
		})
	}
}

// TestIDJAGAWSCIMDClient: a client named by its metadata document URL acts
// for a person; the session name and the wag_client tag carry it.
func TestIDJAGAWSCIMDClient(t *testing.T) {
	sts, got := recordingSTS(t)
	var doc []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/agent.json" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(doc)
	}))
	defer srv.Close()
	clientID := srv.URL + "/agent.json"
	cl, err := mockissuer.New(clientID, nil)
	if err != nil {
		t.Fatal(err)
	}
	var jwks map[string]any
	_ = json.Unmarshal(cl.JWKS(), &jwks)
	doc, _ = json.Marshal(map[string]any{"client_id": clientID, "token_endpoint_auth_method": "private_key_jwt", "jwks": jwks,
		"grant_types": []string{"urn:ietf:params:oauth:grant-type:jwt-bearer"}})
	host := strings.Split(strings.TrimPrefix(srv.URL, "http://"), ":")[0]
	pol, tail := awsPeopleYAML(sts.URL)
	pol = strings.Replace(pol, "clients: ["+secretID+"]", "clients: ["+clientID+"]", 1)
	e := setupIDJAG(t, pol, tail+"cimd:\n  enabled: true\n  allowed_hosts: ["+host+"]\n  allow_loopback: true\n")

	ca, _ := cl.MintClientAssertion(clientID, gwIssuer, nil)
	f := form(e.idjag("00u-alice", clientID, map[string]any{"resource": awsPeople}), "resource", awsPeople,
		"client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", "client_assertion", ca)
	status, body, _ := e.postAs("", "", f)
	if status != 200 {
		t.Fatalf("status %d %v", status, body)
	}
	req := got()[0]
	name := req.Get("RoleSessionName")
	// http://127.0.0.1:<port>/agent.json -> 127-0-0-1-<port>-agent, shortened
	if !strings.HasPrefix(name, "alice+127-0-0-1-") || strings.Count(name, ".") != 1 || len(name) > 64 {
		t.Fatalf("session name %q", name)
	}
	c := jwtPayload(t, req.Get("WebIdentityToken"))
	tags := c["https://aws.amazon.com/tags"].(map[string]any)["principal_tags"].(map[string]any)
	if tags["wag_client"].([]any)[0] != clientID || c["client_id"] != clientID || c["sub"] != "person@corp:alice" {
		t.Fatalf("claims %v", c)
	}
}
