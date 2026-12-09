package sshcert

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cB-Sigma/wag-gateway/backend"
	jwtbackend "github.com/cB-Sigma/wag-gateway/backend/jwt"
	"github.com/cB-Sigma/wag-gateway/people"
	"github.com/cB-Sigma/wag-gateway/policy"
	"github.com/cB-Sigma/wag-gateway/protectedresource"
	"github.com/cB-Sigma/wag-gateway/signing"
	"github.com/cB-Sigma/wag-gateway/wag"
	"github.com/cB-Sigma/wag-gateway/wag/keys"
)

type fakeSigner struct {
	got    *SignRequest
	mutate func(*ssh.Certificate)
}

func (f *fakeSigner) Sign(_ context.Context, r *SignRequest) (*Certificate, error) {
	f.got = r
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(r.PublicKey))
	if err != nil {
		return nil, err
	}
	_, caKey, _ := ed25519.GenerateKey(rand.Reader)
	ca, _ := ssh.NewSignerFromKey(caKey)
	c := &ssh.Certificate{Key: pub, CertType: ssh.UserCert, KeyId: r.KeyID, Serial: 1, ValidPrincipals: r.Principals,
		ValidAfter: uint64(time.Now().Add(-time.Minute).Unix()), ValidBefore: uint64(time.Now().Add(r.TTL).Unix())}
	if f.mutate != nil {
		f.mutate(c)
	}
	if err := c.SignCert(rand.Reader, ca); err != nil {
		return nil, err
	}
	return &Certificate{Certificate: string(ssh.MarshalAuthorizedKey(c)), Serial: "1"}, nil
}
func (f *fakeSigner) MaxTTL() time.Duration { return 10 * time.Minute }

const res = "https://shell.example.com"

func setup(t *testing.T, params map[string]string) (*Handler, *fakeSigner, func(workspace, resource, policyName string) string) {
	t.Helper()
	ks, _ := signing.Generate("ES256")
	rules := []policy.Rule{
		{Name: "shell", Registration: "acme", Backend: "default", Resources: []string{res, "https://mcp.example.com"}, Match: policy.Match{Workspace: []string{"w1"}}, Params: params},
		{Name: "noshell", Registration: "acme", Backend: "default", Resources: []string{"https://other.example"}, Match: policy.Match{Workspace: []string{"w1"}}},
	}
	eng, err := policy.New(rules, map[string]bool{"acme": true}, map[string]bool{"default": true}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	jb, _ := jwtbackend.New(jwtbackend.Options{Name: "default", Issuer: "https://wag.example.com", Keys: ks})
	static, _ := keys.NewStatic(ks.JWKS())
	fs := &fakeSigner{}
	h := &Handler{
		Verifier: &protectedresource.Verifier{Issuer: "https://wag.example.com", AnyAudience: true, Keys: static},
		Policy:   func() *policy.Engine { return eng },
		Signers:  map[string]Signer{"vault-ssh": fs},
	}
	ttl := 10 * time.Minute
	mint := func(workspace, resource, policyName string) string {
		tok, err := jb.Issue(context.Background(), &backend.Request{
			Grant: &wag.Grant{Workspace: workspace}, Agent: wag.AgentKey{Issuer: "https://wip.example", Subject: "agent/1"},
			Registration: "acme", Policy: policyName, Resource: resource, TTL: ttl,
		})
		if err != nil {
			t.Fatal(err)
		}
		return tok.AccessToken
	}
	return h, fs, mint
}

func pubKey(t *testing.T) string {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	sp, _ := ssh.NewPublicKey(pub)
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp)))
}

func call(h http.Handler, token, body string) (int, map[string]any) {
	req := httptest.NewRequest("POST", "/ssh/sign", strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var m map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &m)
	return rec.Code, m
}

func TestSign(t *testing.T) {
	h, fs, mint := setup(t, map[string]string{"ssh_backend": "vault-ssh", "ssh_resource": res, "ssh_principals": "deploy, ops", "ssh_ttl": "2m"})
	key := pubKey(t)
	code, body := call(h, mint("w1", res, "shell"), `{"public_key":"`+key+`","principals":["ops"]}`)
	if code != 200 || body["certificate"] == "" {
		t.Fatalf("%d %v", code, body)
	}
	if strings.Join(fs.got.Principals, ",") != "ops" || fs.got.TTL != 2*time.Minute || fs.got.KeyID != "wag:acme:agent/1" {
		t.Fatalf("%+v", fs.got)
	}
	// Vault may return principals in another order.
	fs.mutate = func(c *ssh.Certificate) { slices.Reverse(c.ValidPrincipals) }
	if code, body := call(h, mint("w1", res, "shell"), `{"public_key":"`+key+`","principals":["deploy","ops"]}`); code != 200 {
		t.Fatalf("reordered principals: %d %v", code, body)
	}
	fs.mutate = nil
	// Default: all principals of the policy.
	code, _ = call(h, mint("w1", res, "shell"), `{"public_key":"`+key+`"}`)
	if code != 200 || strings.Join(fs.got.Principals, ",") != "deploy,ops" {
		t.Fatalf("%d %v", code, fs.got.Principals)
	}
}

func TestRefusals(t *testing.T) {
	h, fs, mint := setup(t, map[string]string{"ssh_backend": "vault-ssh", "ssh_resource": res, "ssh_principals": "deploy"})
	key := pubKey(t)
	good := `{"public_key":"` + key + `"}`
	cases := []struct {
		name  string
		token string
		body  string
		code  int
	}{
		{"no token", "", good, 401},
		{"garbage token", "x.y.z", good, 401},
		{"principal not allowed", mint("w1", res, "shell"), `{"public_key":"` + key + `","principals":["root"]}`, 403},
		{"agent no longer matches", mint("w2", res, "shell"), good, 403},
		{"policy without ssh", mint("w1", "https://other.example", "noshell"), good, 403},
		{"audience not in policy", mint("w1", "https://other.example", "shell"), good, 403},
		{"token for another resource of the same policy", mint("w1", "https://mcp.example.com", "shell"), good, 403},
		{"trailing data", mint("w1", res, "shell"), good + "{}", 400},
		{"unknown policy", mint("w1", res, "gone"), good, 403},
		{"bad key", mint("w1", res, "shell"), `{"public_key":"ssh-rsa AAAA"}`, 400},
		{"unknown field", mint("w1", res, "shell"), `{"public_key":"` + key + `","ttl":"1h"}`, 400},
	}
	for _, c := range cases {
		code, body := call(h, c.token, c.body)
		if code != c.code {
			t.Errorf("%s: %d %v", c.name, code, body)
		}
	}
	// The CA's answer is checked.
	for name, m := range map[string]func(*ssh.Certificate){
		"host cert":       func(c *ssh.Certificate) { c.CertType = ssh.HostCert },
		"extra principal": func(c *ssh.Certificate) { c.ValidPrincipals = append(c.ValidPrincipals, "root") },
		"too long":        func(c *ssh.Certificate) { c.ValidBefore = uint64(time.Now().Add(24 * time.Hour).Unix()) },
		"forever":         func(c *ssh.Certificate) { c.ValidBefore = ssh.CertTimeInfinity },
	} {
		fs.mutate = m
		if code, _ := call(h, mint("w1", res, "shell"), good); code != 502 {
			t.Errorf("%s: %d", name, code)
		}
	}
	fs.mutate = func(c *ssh.Certificate) {
		other, _, _ := ed25519.GenerateKey(rand.Reader)
		c.Key, _ = ssh.NewPublicKey(other)
	}
	if code, _ := call(h, mint("w1", res, "shell"), good); code != 502 {
		t.Errorf("wrong key: %d", code)
	}
}

func TestCertNeverOutlivesToken(t *testing.T) {
	h, fs, mint := setup(t, map[string]string{"ssh_backend": "vault-ssh", "ssh_resource": res, "ssh_principals": "deploy", "ssh_ttl": "1h"})
	if code, body := call(h, mint("w1", res, "shell"), `{"public_key":"`+pubKey(t)+`"}`); code != 200 {
		t.Fatalf("%d %v", code, body)
	}
	if fs.got.TTL > 10*time.Minute {
		t.Fatalf("certificate TTL %s exceeds the 10m access token", fs.got.TTL)
	}
}

func TestCheckPolicy(t *testing.T) {
	signers := map[string]Signer{"vault-ssh": &fakeSigner{}}
	ok := &policy.Rule{Name: "r", Resources: []string{res}, Params: map[string]string{"ssh_backend": "vault-ssh", "ssh_resource": res, "ssh_principals": "a"}}
	if err := CheckPolicy(ok, signers); err != nil {
		t.Fatal(err)
	}
	for _, p := range []map[string]string{
		{"ssh_backend": "nope", "ssh_resource": res, "ssh_principals": "a"},
		{"ssh_backend": "vault-ssh", "ssh_principals": "a"},
		{"ssh_backend": "vault-ssh", "ssh_resource": "https://x", "ssh_principals": "a"},
		{"ssh_backend": "vault-ssh", "ssh_resource": res},
		{"ssh_backend": "vault-ssh", "ssh_resource": res, "ssh_principals": "a", "ssh_ttl": "1ms"},
	} {
		if err := CheckPolicy(&policy.Rule{Name: "r", Resources: []string{res}, Params: p}, signers); err == nil {
			t.Errorf("accepted %v", p)
		}
	}
}

func TestSignForPeople(t *testing.T) {
	ks, _ := signing.Generate("ES256")
	params := map[string]string{"ssh_backend": "vault-ssh", "ssh_resource": res, "ssh_ttl": "2m"}
	rules := []policy.Rule{
		{Name: "people-shell", IdentityProvider: "corp", Backend: "default", Resources: []string{res}, Params: params,
			Match: policy.Match{Users: []string{"alice", "bob"}, Clients: []string{"desk-agent"}}},
		{Name: "people-all", IdentityProvider: "corp", Backend: "default", Resources: []string{res}, Params: params,
			Match: policy.Match{AllUsers: true}},
		{Name: "agent-shell", Registration: "acme", Backend: "default", Resources: []string{res},
			Match: policy.Match{Workspace: []string{"w1"}}, Params: map[string]string{"ssh_backend": "vault-ssh", "ssh_resource": res, "ssh_principals": "deploy"}},
	}
	eng, err := policy.NewEngine(rules, policy.Known{Registrations: map[string]bool{"acme": true},
		IdentityProviders: map[string]bool{"corp": true}, Backends: map[string]bool{"default": true}}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range eng.Rules() {
		if err := CheckPolicy(r, map[string]Signer{"vault-ssh": nil}); err != nil {
			t.Fatal(err)
		}
	}
	dir, err := people.New([]people.User{
		{Name: "alice", Links: []people.Link{{IdentityProvider: "corp", Subject: "00u1"}}, SSHPrincipals: []string{"alice", "alice-admin"}},
		{Name: "bob", Links: []people.Link{{IdentityProvider: "corp", Subject: "00u2"}}},
	}, map[string]people.IdentityProvider{"corp": {}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	jb, _ := jwtbackend.New(jwtbackend.Options{Name: "default", Issuer: "https://wag.example.com", Keys: ks})
	static, _ := keys.NewStatic(ks.JWKS())
	fs := &fakeSigner{}
	h := &Handler{
		Verifier:    &protectedresource.Verifier{Issuer: "https://wag.example.com", AnyAudience: true, Keys: static, AcceptPeople: true},
		Policy:      func() *policy.Engine { return eng },
		Signers:     map[string]Signer{"vault-ssh": fs},
		People:      func() *people.Directory { return dir },
		ClientKnown: func(id string) bool { return id == "desk-agent" || id == "other-client" || id == "idp-revoked" },
		IdentityProviderAllows: func(idp, iss, tenant, client string) bool {
			if tenant != "" {
				return false
			}
			return idp == "corp" && iss == "https://idp.example.com" && client != "idp-revoked"
		},
	}
	subjects := map[string]string{"alice": "00u1", "bob": "00u2", "carol": "00u3", "dave": "00u4"}
	mintAs := func(user, subject, client, policyName, resource string) string {
		tok, err := jb.Issue(context.Background(), &backend.Request{
			Person: &backend.Person{User: user, IdentityProvider: "corp", Issuer: "https://idp.example.com", Subject: subject, ClientID: client},
			Policy: policyName, Resource: resource, TTL: 10 * time.Minute,
		})
		if err != nil {
			t.Fatal(err)
		}
		return tok.AccessToken
	}
	mint := func(user, client, policyName, resource string) string {
		return mintAs(user, subjects[user], client, policyName, resource)
	}
	key := pubKey(t)
	good := `{"public_key":"` + key + `"}`
	code, body := call(h, mint("alice", "desk-agent", "people-shell", res), good)
	if code != 200 {
		t.Fatalf("%d %v", code, body)
	}
	if strings.Join(fs.got.Principals, ",") != "alice,alice-admin" || fs.got.KeyID != "idjag:corp:alice:client:desk-agent" || fs.got.TTL != 2*time.Minute {
		t.Fatalf("%+v", fs.got)
	}
	if code, _ := call(h, mint("bob", "desk-agent", "people-shell", res), good); code != 200 || strings.Join(fs.got.Principals, ",") != "bob" {
		t.Fatalf("bob: %d %v", code, fs.got.Principals)
	}
	for name, tc := range map[string]struct{ tok, body string }{
		"another person's principal": {mint("bob", "desk-agent", "people-shell", res), `{"public_key":"` + key + `","principals":["alice"]}`},
		"client not in policy":       {mint("alice", "other-client", "people-shell", res), good},
		"user no longer linked":      {mint("carol", "desk-agent", "people-shell", res), good},
		"agent policy":               {mint("alice", "desk-agent", "agent-shell", res), good},
		"wrong resource":             {mint("alice", "desk-agent", "people-shell", "https://other.example"), good},
		"subject no longer linked":   {mintAs("alice", "00u-old", "desk-agent", "people-shell", res), good},
		"client removed":             {mint("alice", "gone-client", "people-all", res), good},
		"user in policy, not linked": {mint("dave", "desk-agent", "people-all", res), good},
		"client revoked at the IdP":  {mint("alice", "idp-revoked", "people-all", res), good},
	} {
		if code, body := call(h, tc.tok, tc.body); code != 403 {
			t.Errorf("%s: %d %v", name, code, body)
		}
	}
	// Without a people directory, person tokens are refused.
	h.People = nil
	if code, _ := call(h, mint("alice", "desk-agent", "people-shell", res), good); code != 403 {
		t.Fatalf("no directory: %d", code)
	}
	// A policy for people may not set ssh_principals.
	bad := policy.Rule{Name: "x", IdentityProvider: "corp", Resources: []string{res},
		Params: map[string]string{"ssh_backend": "vault-ssh", "ssh_resource": res, "ssh_principals": "root"}}
	if err := CheckPolicy(&bad, map[string]Signer{"vault-ssh": fs}); err == nil {
		t.Fatal("ssh_principals accepted on a policy for people")
	}
}

// A rule that names an external policy is never signed for without asking
// it: a refusal or an unreachable PDP stops the signature, and a handler
// without the check refuses outright. The check sees the deduplicated
// principals that will be signed.
func TestExternalPolicyAtSign(t *testing.T) {
	h, fs, mint := setup(t, map[string]string{"ssh_backend": "vault-ssh", "ssh_resource": res, "ssh_principals": "deploy, ops, deploy"})
	eng := h.Policy()
	r, _ := eng.Rule("shell")
	rules := []policy.Rule{*r}
	rules[0].ExternalPolicy = "pdp"
	withPDP, err := policy.New(rules, map[string]bool{"acme": true}, map[string]bool{"default": true}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	h.Policy = func() *policy.Engine { return withPDP }
	key := pubKey(t)
	tok := mint("w1", res, "shell")

	if code, _ := call(h, tok, `{"public_key":"`+key+`"}`); code != 500 || fs.got != nil {
		t.Fatalf("no check configured: %d, signed %v", code, fs.got)
	}
	var asked []string
	answer, down := "no", false
	h.External = func(_ context.Context, _ *policy.Rule, _ *jwtbackend.Claims, p []string, _ time.Duration) (string, bool) {
		asked = p
		if answer == "yes" {
			return "", false
		}
		return answer, down
	}
	if code, body := call(h, tok, `{"public_key":"`+key+`"}`); code != 403 || body["error"] != "access_denied" || fs.got != nil {
		t.Fatalf("PDP no: %d %v", code, body)
	}
	if strings.Join(asked, ",") != "deploy,ops" {
		t.Fatalf("asked about %v", asked)
	}
	down = true
	if code, body := call(h, tok, `{"public_key":"`+key+`"}`); code != 503 || body["error"] != "temporarily_unavailable" || fs.got != nil {
		t.Fatalf("PDP down: %d %v", code, body)
	}
	answer = "yes"
	if code, body := call(h, tok, `{"public_key":"`+key+`"}`); code != 200 || strings.Join(fs.got.Principals, ",") != "deploy,ops" {
		t.Fatalf("PDP yes: %d %v %v", code, body, fs.got)
	}
}
