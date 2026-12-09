package server

import (
	"fmt"
	"testing"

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
