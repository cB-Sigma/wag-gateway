package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/cB-Sigma/oauth-wag/go/idjag"

	"github.com/cB-Sigma/wag-gateway/backend"
	jwtbackend "github.com/cB-Sigma/wag-gateway/backend/jwt"
	"github.com/cB-Sigma/wag-gateway/entrapeople"
	"github.com/cB-Sigma/wag-gateway/extpolicy"

	"github.com/cB-Sigma/wag-gateway/people"
	"github.com/cB-Sigma/wag-gateway/policy"
	"github.com/cB-Sigma/wag-gateway/wag"
)

// A person's SSH principals are their own (users[].ssh_principals), not
// the policy's; other resources of the policy carry no principals.
func TestResourcePropsSSH(t *testing.T) {
	rule := &policy.Rule{Name: "shell", Backend: "default", Params: map[string]string{
		"ssh_backend": "vault-ssh", "ssh_resource": "https://ssh.example.com", "vault_role": "r"}}
	alice := &people.User{Name: "alice", SSHPrincipals: []string{"alice", "deploy", "alice"}}
	p := resourceProps(&policy.Decision{Rule: rule, Resource: "https://ssh.example.com"}, alice)
	if fmt.Sprint(p["ssh_principals"]) != "[alice deploy]" || p["ssh_ttl"] != int64(300) {
		t.Fatalf("%v", p)
	}
	if params := p["params"].(map[string]string); params["vault_role"] != "r" {
		t.Fatalf("params %v", params)
	}
	p = resourceProps(&policy.Decision{Rule: rule, Resource: "https://other.example.com"}, alice)
	if _, ok := p["ssh_principals"]; ok {
		t.Fatalf("principals on another resource: %v", p)
	}
	// The props are a copy: the PDP request can't change the policy.
	p["params"].(map[string]string)["vault_role"] = "x"
	if rule.Params["vault_role"] != "r" {
		t.Fatal("params aliased")
	}
}

type downstreamBackend struct{ backend.Backend }

func (downstreamBackend) LifetimeSetDownstream() bool { return true }

// For a backend whose downstream system sets the lifetime, the PDP is told
// the downstream cap, not only the policy's token_ttl.
func TestMaxTTL(t *testing.T) {
	s := &Server{cfg: Config{MaxDownstreamTTL: 2 * time.Hour, Backends: map[string]backend.Backend{
		"entra": downstreamBackend{}, "jwt": nil}}}
	if got := s.maxTTL(&policy.Decision{Rule: &policy.Rule{Backend: "entra"}, TTL: 5 * time.Minute}); got != 2*time.Hour {
		t.Fatalf("entra: %s", got)
	}
	if got := s.maxTTL(&policy.Decision{Rule: &policy.Rule{Backend: "jwt"}, TTL: 5 * time.Minute}); got != 5*time.Minute {
		t.Fatalf("jwt: %s", got)
	}
}

// At /ssh/sign the PDP sees the same subject (and grant type) as when the
// access token was issued, for agents, ID-JAG people and Entra people; the
// rule's own backend; deduplicated principals; and never an email link.
func TestSSHExternalSubject(t *testing.T) {
	var mu sync.Mutex
	var last map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		last = nil
		_ = json.NewDecoder(r.Body).Decode(&last)
		_, _ = w.Write([]byte(`{"decision": true}`))
	}))
	defer srv.Close()
	pdp, err := extpolicy.New(extpolicy.Options{Name: "pdp", Kind: extpolicy.KindAuthZEN, URL: srv.URL, AllowHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	check := SSHExternal(map[string]*extpolicy.Client{"pdp": pdp}, func(idp string) bool { return idp == "entra-corp" })
	rule := &policy.Rule{Name: "shell", Backend: "default", ExternalPolicy: "pdp", Params: map[string]string{"ssh_backend": "vault-ssh"}}
	sent := func(c *jwtbackend.Claims) (map[string]any, map[string]any, map[string]any) {
		t.Helper()
		if refusal, _ := check(context.Background(), rule, c, []string{"deploy"}, time.Minute); refusal != "" {
			t.Fatal(refusal)
		}
		mu.Lock()
		defer mu.Unlock()
		subj, _ := last["subject"].(map[string]any)
		res, _ := last["resource"].(map[string]any)
		ctx, _ := last["context"].(map[string]any)
		return subj, res, ctx
	}
	asJSON := func(e extpolicy.Entity) map[string]any {
		b, _ := json.Marshal(e)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		return m
	}

	// An Entra person, linked by email.
	entraRes := &entrapeople.Result{Tenant: &entrapeople.Tenant{Name: "entra-corp"}, Issuer: "https://login.microsoftonline.com/tid/v2.0",
		TID: "tid", OID: "oid-1", Azp: "app-1"}
	issued := asJSON(entraPersonSubject(entraRes, "desk", "alice", "link-id"))
	subj, res, ctx := sent(&jwtbackend.Claims{Audience: "https://ssh.example.com", Person: &jwtbackend.PersonClaims{
		IdentityProvider: "entra-corp", Issuer: entraRes.Issuer, Subject: "oid-1", Tenant: "tid", User: "alice", ClientID: "desk",
		EmailLink: "link-id"}})
	ip, sp := issued["properties"].(map[string]any), subj["properties"].(map[string]any)
	delete(ip, "entra_azp") // known only at issuance
	if fmt.Sprint(ip) != fmt.Sprint(sp) || subj["id"] != "alice" || ctx["grant_type"] != "entra-obo" {
		t.Fatalf("entra: issued %v, at sign %v (%v)", ip, sp, ctx["grant_type"])
	}
	if _, ok := sp["email_link"]; ok || sp["linked_by"] != "email" {
		t.Fatalf("email link sent: %v", sp)
	}
	props := res["properties"].(map[string]any)
	if props["backend"] != "default" || fmt.Sprint(props["ssh_principals"]) != "[deploy]" || props["ssh_ttl"] != float64(60) {
		t.Fatalf("resource %v", res)
	}

	// An ID-JAG person.
	idjagRes := &idjag.Result{Registration: "corp", ClientID: "desk"}
	idjagRes.User.Issuer, idjagRes.User.Subject = "https://idp.example.com", "00u-alice"
	issued = asJSON(personSubject(idjagRes, "alice", ""))
	subj, _, ctx = sent(&jwtbackend.Claims{Audience: "https://ssh.example.com", Person: &jwtbackend.PersonClaims{
		IdentityProvider: "corp", Issuer: "https://idp.example.com", Subject: "00u-alice", User: "alice", ClientID: "desk"}})
	if fmt.Sprint(issued) != fmt.Sprint(subj) || ctx["grant_type"] != "id-jag" {
		t.Fatalf("id-jag: issued %v, at sign %v", issued, subj)
	}

	// An agent.
	g := &wag.Grant{Registration: "acme", Agent: wag.AgentKey{Issuer: "https://wip.example.com", Subject: "agent-1", Tenant: "t"},
		Workspace: "w", AgentID: "a"}
	issued = asJSON(agentSubject(g))
	subj, _, ctx = sent(&jwtbackend.Claims{Audience: "https://ssh.example.com", WAG: &jwtbackend.WAGClaims{
		Issuer: "https://wip.example.com", Subject: "agent-1", Tenant: "t", Workspace: "w", AgentID: "a", Registration: "acme"}})
	if fmt.Sprint(issued) != fmt.Sprint(subj) || ctx["grant_type"] != "wag" {
		t.Fatalf("agent: issued %v, at sign %v", issued, subj)
	}
}
