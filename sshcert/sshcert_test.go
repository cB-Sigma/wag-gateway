package sshcert

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cB-Sigma/wag-gateway/backend"
	jwtbackend "github.com/cB-Sigma/wag-gateway/backend/jwt"
	"github.com/cB-Sigma/wag-gateway/policy"
	"github.com/cB-Sigma/wag-gateway/protectedresource"
	"github.com/cB-Sigma/wag-gateway/signing"
	"github.com/cB-Sigma/wag-gateway/wag"
	"github.com/cB-Sigma/wag-gateway/wag/keys"
)

type fakeSigner struct{ got *SignRequest }

func (f *fakeSigner) Sign(_ context.Context, r *SignRequest) (*Certificate, error) {
	f.got = r
	return &Certificate{Certificate: "ssh-ed25519-cert-v01@openssh.com AAAA", Serial: "1"}, nil
}
func (f *fakeSigner) MaxTTL() time.Duration { return 10 * time.Minute }

const res = "https://shell.example.com"

func setup(t *testing.T, params map[string]string) (*Handler, *fakeSigner, func(workspace, resource, policyName string) string) {
	t.Helper()
	ks, _ := signing.Generate("ES256")
	rules := []policy.Rule{
		{Name: "shell", Registration: "acme", Backend: "default", Resources: []string{res}, Match: policy.Match{Workspace: []string{"w1"}}, Params: params},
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
	mint := func(workspace, resource, policyName string) string {
		tok, err := jb.Issue(context.Background(), &backend.Request{
			Grant: &wag.Grant{Workspace: workspace}, Agent: wag.AgentKey{Issuer: "https://wip.example", Subject: "agent/1"},
			Registration: "acme", Policy: policyName, Resource: resource, TTL: time.Minute,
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
	h, fs, mint := setup(t, map[string]string{"ssh_backend": "vault-ssh", "ssh_principals": "deploy, ops", "ssh_ttl": "2m"})
	key := pubKey(t)
	code, body := call(h, mint("w1", res, "shell"), `{"public_key":"`+key+`","principals":["ops"]}`)
	if code != 200 || body["certificate"] == "" {
		t.Fatalf("%d %v", code, body)
	}
	if strings.Join(fs.got.Principals, ",") != "ops" || fs.got.TTL != 2*time.Minute || fs.got.KeyID != "wag:acme:agent/1" {
		t.Fatalf("%+v", fs.got)
	}
	// Default: all principals of the policy.
	code, _ = call(h, mint("w1", res, "shell"), `{"public_key":"`+key+`"}`)
	if code != 200 || strings.Join(fs.got.Principals, ",") != "deploy,ops" {
		t.Fatalf("%d %v", code, fs.got.Principals)
	}
}

func TestRefusals(t *testing.T) {
	h, _, mint := setup(t, map[string]string{"ssh_backend": "vault-ssh", "ssh_principals": "deploy"})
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
}
