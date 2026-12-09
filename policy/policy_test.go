package policy

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/cB-Sigma/wag-gateway/wag"
)

var (
	regs     = map[string]bool{"acme": true, "other": true}
	backends = map[string]bool{"default": true}
)

func grant(mut func(*wag.Grant)) *wag.Grant {
	g := &wag.Grant{Registration: "acme", Subject: "agent/1", Workspace: "w1", AgentID: "a1",
		Claims: map[string]json.RawMessage{"platform": json.RawMessage(`"managed_agents"`), "roles": json.RawMessage(`["x"]`)}}
	if mut != nil {
		mut(g)
	}
	return g
}

func engine(t *testing.T, rules ...Rule) *Engine {
	t.Helper()
	e, err := New(rules, regs, backends, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func reason(t *testing.T, err error) wag.Reason {
	t.Helper()
	var we *wag.Error
	if !errors.As(err, &we) {
		t.Fatalf("not a wag.Error: %v", err)
	}
	return we.Reason
}

func TestNewValidation(t *testing.T) {
	base := Rule{Name: "r", Registration: "acme", Backend: "default", Resources: []string{"https://r.example"}, Match: Match{AgentID: []string{"a1"}}}
	bad := []func(*Rule){
		func(r *Rule) { r.Name = "" },
		func(r *Rule) { r.Registration = "nope" },
		func(r *Rule) { r.Backend = "nope" },
		func(r *Rule) { r.Match = Match{} },
		func(r *Rule) { r.Match.AllAgents = true },
		func(r *Rule) { r.Match = Match{Claims: map[string][]string{"nickname": {"x"}}} },
		func(r *Rule) { r.Match = Match{SubPrefix: []string{""}} },
		func(r *Rule) { r.Resources = nil },
		func(r *Rule) { r.Resources = []string{"not a uri"} },
		func(r *Rule) { r.Resources = []string{"https://r.example#f"} },
		func(r *Rule) { r.Scopes = Scopes{Allowed: []string{"a"}, Default: []string{"b"}} },
		func(r *Rule) { r.Scopes = Scopes{Allowed: []string{"a b"}} },
		func(r *Rule) { r.Scopes.Mode = "loose" },
		func(r *Rule) { r.TokenTTL = -time.Second },
	}
	for i, m := range bad {
		r := base
		m(&r)
		if _, err := New([]Rule{r}, regs, backends, time.Minute); err == nil {
			t.Errorf("case %d accepted", i)
		}
	}
	if _, err := New([]Rule{base, base}, regs, backends, time.Minute); err == nil {
		t.Error("duplicate names accepted")
	}
	e := engine(t, Rule{Name: "all", Registration: "acme", Backend: "default", Resources: []string{"https://r.example"},
		Match: Match{AllAgents: true}, TokenTTL: time.Hour})
	if r, _ := e.Rule("all"); r.TokenTTL != 10*time.Minute {
		t.Fatalf("ttl not capped: %s", r.TokenTTL)
	}
	if len(e.AllAgentsRules()) != 1 {
		t.Fatal("all-agents rule not reported")
	}
}

func TestMatching(t *testing.T) {
	res := "https://r.example"
	mk := func(m Match) *Engine {
		return engine(t, Rule{Name: "r", Registration: "acme", Backend: "default", Resources: []string{res}, Match: m})
	}
	cases := []struct {
		m    Match
		g    *wag.Grant
		want bool
	}{
		{Match{Workspace: []string{"w1"}}, grant(nil), true},
		{Match{Workspace: []string{"w2"}}, grant(nil), false},
		{Match{Workspace: []string{"w1"}, AgentID: []string{"a2"}}, grant(nil), false},
		{Match{Subject: []string{"agent/1"}}, grant(nil), true},
		{Match{Subject: []string{"AGENT/1"}}, grant(nil), false},
		{Match{SubPrefix: []string{"agent/"}}, grant(nil), true},
		{Match{Claims: map[string][]string{"platform": {"managed_agents"}}}, grant(nil), true},
		{Match{Claims: map[string][]string{"roles": {"x"}}}, grant(nil), true},
		{Match{Claims: map[string][]string{"roles": {"y"}}}, grant(nil), false},
		{Match{AudTenant: []string{"prod"}}, grant(func(g *wag.Grant) { g.AudTenant = "prod" }), true},
		{Match{AudTenant: []string{"prod"}}, grant(nil), false},
		{Match{AgentID: []string{"a1"}}, grant(func(g *wag.Grant) { g.Registration = "other" }), false},
	}
	for i, c := range cases {
		_, err := mk(c.m).Decide(c.g, res, "", false)
		if (err == nil) != c.want {
			t.Errorf("case %d: err=%v want match=%v", i, err, c.want)
		}
		if err != nil && reason(t, err) != wag.ReasonAgentNotAllowed {
			t.Errorf("case %d: reason %s", i, reason(t, err))
		}
	}
}

func TestResourceAndScopes(t *testing.T) {
	res := "https://r.example"
	strict := Rule{Name: "s", Registration: "acme", Backend: "default", Resources: []string{res}, Match: Match{AgentID: []string{"a1"}},
		Scopes: Scopes{Allowed: []string{"read", "write"}, Default: []string{"read"}}}
	e := engine(t, strict)

	if _, err := e.Decide(grant(nil), "", "", false); reason(t, err) != wag.ReasonResourceMissing {
		t.Fatal("missing resource")
	}
	if _, err := e.Decide(grant(nil), "https://other.example", "", false); reason(t, err) != wag.ReasonResourceNotAllowed {
		t.Fatal("other resource")
	}
	d, err := e.Decide(grant(nil), res, "", false)
	if err != nil || len(d.Scopes) != 1 || d.Scopes[0] != "read" || d.TTL != DefaultTokenTTL {
		t.Fatalf("default scope: %v %+v", err, d)
	}
	if _, err := e.Decide(grant(nil), res, "read admin", true); reason(t, err) != wag.ReasonScopeNotAllowed {
		t.Fatal("strict mode")
	}
	// An empty scope parameter counts as absent: the default applies.
	d, err = e.Decide(grant(nil), res, "", true)
	if err != nil || len(d.Scopes) != 1 || d.Scopes[0] != "read" {
		t.Fatalf("explicit empty scope: %v %+v", err, d)
	}
	// Grant scope claim is an upper bound and stands in for an absent parameter.
	g := grant(func(g *wag.Grant) { g.Scope, g.ScopePresent = []string{"write"}, true })
	if _, err := e.Decide(g, res, "read", true); reason(t, err) != wag.ReasonScopeNotAllowed {
		t.Fatal("upper bound")
	}
	// Absent parameter: the grant's scopes that the rule allows, in grant order.
	d, err = e.Decide(g, res, "", false)
	if err != nil || len(d.Scopes) != 1 || d.Scopes[0] != "write" {
		t.Fatalf("grant scopes: %v %+v", err, d)
	}
	g2 := grant(func(g *wag.Grant) { g.Scope, g.ScopePresent = []string{"admin"}, true })
	if _, err := e.Decide(g2, res, "", false); reason(t, err) != wag.ReasonScopeNotAllowed {
		t.Fatal("grant scopes outside the rule should be refused")
	}

	subset := strict
	subset.Name, subset.Scopes.Mode = "sub", ScopeSubset
	e2 := engine(t, subset)
	d, err = e2.Decide(grant(nil), res, "read admin", true)
	if err != nil || len(d.Scopes) != 1 || d.Scopes[0] != "read" {
		t.Fatalf("subset: %v %+v", err, d)
	}
	if _, err := e2.Decide(grant(nil), res, "admin", true); reason(t, err) != wag.ReasonScopeNotAllowed {
		t.Fatal("subset with nothing left")
	}
}

func TestFirstMatchCoveringResourceWins(t *testing.T) {
	a := Rule{Name: "a", Registration: "acme", Backend: "default", Resources: []string{"https://a.example"}, Match: Match{AgentID: []string{"a1"}}}
	b := Rule{Name: "b", Registration: "acme", Backend: "default", Resources: []string{"https://b.example"}, Match: Match{Workspace: []string{"w1"}}}
	e := engine(t, a, b)
	d, err := e.Decide(grant(nil), "https://b.example", "", false)
	if err != nil || d.Rule.Name != "b" {
		t.Fatalf("%v %+v", err, d)
	}
}
