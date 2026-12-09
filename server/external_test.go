package server

import (
	"fmt"
	"testing"
	"time"

	"github.com/cB-Sigma/wag-gateway/backend"

	"github.com/cB-Sigma/wag-gateway/people"
	"github.com/cB-Sigma/wag-gateway/policy"
)

// A person's SSH principals are their own (users[].ssh_principals), not
// the policy's; other resources of the policy carry no principals.
func TestResourcePropsSSH(t *testing.T) {
	rule := &policy.Rule{Name: "shell", Backend: "default", Params: map[string]string{
		"ssh_backend": "vault-ssh", "ssh_resource": "https://ssh.example.com", "vault_role": "r"}}
	alice := &people.User{Name: "alice", SSHPrincipals: []string{"alice", "deploy"}}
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
