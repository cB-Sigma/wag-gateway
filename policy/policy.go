// Package policy decides what a validated Workload Authorization Grant may
// obtain: which resource, which scopes, which backend and for how long.
//
// Rules are evaluated in order; the first rule that matches the agent and
// lists the requested resource wins. A rule must narrow below its issuer
// registration (by workspace, agent_id, sub, aud_tenant or another claim)
// unless it explicitly opts into every agent of the registration. Nothing
// here ever widens what the registration and the grant allow.
package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/cB-Sigma/wag-gateway/wag"
)

// Scope modes.
const (
	// ScopeStrict refuses the request if any requested scope is not allowed.
	ScopeStrict = "strict"
	// ScopeSubset grants the allowed subset of the requested scopes and
	// refuses only if none remains.
	ScopeSubset = "subset"
)

// Match narrows a rule to some agents of a registration. Every non-empty
// field must match (AND); within a field any listed value matches (OR).
type Match struct {
	Workspace []string
	AgentID   []string
	Subject   []string
	SubPrefix []string
	AudTenant []string
	Claims    map[string][]string // string-valued claims
	AllAgents bool                // explicit opt-in to every agent of the registration

	// People (ID-JAG rules): Users are local user names from the link
	// table, Clients the OAuth clients that may act for them. A person rule
	// lists users or sets AllUsers; Clients narrows further.
	Users    []string
	Clients  []string
	AllUsers bool

	hasNarrow bool
}

// Scopes configures scope handling.
type Scopes struct {
	Allowed []string
	Default []string
	Mode    string // strict (default) or subset
}

// Rule is one policy.
type Rule struct {
	Name string
	// Registration names a WAG issuer registration (agent rules), or
	// IdentityProvider an ID-JAG identity provider (person rules); exactly
	// one is set.
	Registration     string
	IdentityProvider string
	Match            Match
	Resources        []string
	Scopes           Scopes
	TokenTTL         time.Duration
	Backend          string
	// Params are passed to the backend verbatim (e.g. a Vault role).
	Params map[string]string
	// ExternalPolicy names an external policy decision point that must
	// also allow requests this rule allows ("" for none).
	ExternalPolicy string
}

// Decision is the outcome of a successful evaluation.
type Decision struct {
	Rule     *Rule
	Resource string
	Scopes   []string
	TTL      time.Duration
}

// Engine evaluates rules.
type Engine struct {
	rules  []*Rule
	maxTTL time.Duration
}

// DefaultTokenTTL applies when a rule sets none.
const DefaultTokenTTL = 5 * time.Minute

// Known lists the names rules may refer to.
type Known struct {
	Registrations     map[string]bool // WAG issuer registrations
	IdentityProviders map[string]bool // ID-JAG identity providers
	Backends          map[string]bool
}

// New checks rules against the known registration and backend names.
func New(rules []Rule, registrations, backends map[string]bool, maxTTL time.Duration) (*Engine, error) {
	return NewEngine(rules, Known{Registrations: registrations, Backends: backends}, maxTTL)
}

// IsPerson reports whether the rule applies to people (ID-JAG).
func (r *Rule) IsPerson() bool { return r.IdentityProvider != "" }

// checkPersonMatch validates a person rule's matcher.
func checkPersonMatch(r *Rule, known Known) error {
	m := &r.Match
	switch {
	case r.Registration != "":
		return fmt.Errorf("policy %q: set issuer (agents) or identity_provider (people), not both", r.Name)
	case !known.IdentityProviders[r.IdentityProvider]:
		return fmt.Errorf("policy %q: unknown identity provider %q", r.Name, r.IdentityProvider)
	case len(m.Workspace)+len(m.AgentID)+len(m.Subject)+len(m.SubPrefix)+len(m.AudTenant)+len(m.Claims) > 0 || m.AllAgents:
		return fmt.Errorf("policy %q: a policy for people matches users and clients, not agent matchers", r.Name)
	case len(m.Users) == 0 && !m.AllUsers:
		return fmt.Errorf("policy %q: list users, or set all_users: true to allow every linked user of %q", r.Name, r.IdentityProvider)
	case len(m.Users) > 0 && m.AllUsers:
		return fmt.Errorf("policy %q: all_users cannot be combined with users", r.Name)
	}
	for _, list := range [][]string{m.Users, m.Clients} {
		for _, v := range list {
			if v == "" {
				return fmt.Errorf("policy %q: matchers must not contain empty values", r.Name)
			}
		}
	}
	return nil
}

// NewEngine checks rules against the known names.
func NewEngine(rules []Rule, known Known, maxTTL time.Duration) (*Engine, error) {
	registrations, backends := known.Registrations, known.Backends
	if maxTTL <= 0 {
		return nil, errors.New("policy: max token TTL must be positive")
	}
	e := &Engine{maxTTL: maxTTL}
	names := map[string]bool{}
	for i := range rules {
		r := rules[i]
		if r.Name == "" {
			return nil, fmt.Errorf("policy: rule %d has no name", i)
		}
		if names[r.Name] {
			return nil, fmt.Errorf("policy: duplicate rule %q", r.Name)
		}
		names[r.Name] = true
		if !backends[r.Backend] {
			return nil, fmt.Errorf("policy %q: unknown backend %q", r.Name, r.Backend)
		}
		m := &r.Match
		if r.IsPerson() {
			if err := checkPersonMatch(&r, known); err != nil {
				return nil, err
			}
		} else if !registrations[r.Registration] {
			return nil, fmt.Errorf("policy %q: unknown registration %q", r.Name, r.Registration)
		} else if len(m.Users)+len(m.Clients) > 0 || m.AllUsers {
			return nil, fmt.Errorf("policy %q: users, clients and all_users apply to policies for people (identity_provider)", r.Name)
		}
		m.hasNarrow = len(m.Workspace)+len(m.AgentID)+len(m.Subject)+len(m.SubPrefix)+len(m.AudTenant)+len(m.Claims) > 0
		if !r.IsPerson() && !m.hasNarrow && !m.AllAgents {
			return nil, fmt.Errorf("policy %q: match nothing narrower than the registration; list workspace, agent_id, sub, sub_prefix, aud_tenant or claims, or set all_agents: true to allow every agent of %q", r.Name, r.Registration)
		}
		if m.hasNarrow && m.AllAgents {
			return nil, fmt.Errorf("policy %q: all_agents cannot be combined with other matchers", r.Name)
		}
		for _, list := range [][]string{m.Workspace, m.AgentID, m.Subject, m.SubPrefix, m.AudTenant} {
			for _, v := range list {
				if v == "" {
					return nil, fmt.Errorf("policy %q: matchers must not contain empty values", r.Name)
				}
			}
		}
		for _, vs := range m.Claims {
			for _, v := range vs {
				if v == "" {
					return nil, fmt.Errorf("policy %q: claim matchers must not contain empty values", r.Name)
				}
			}
		}
		for k, vs := range m.Claims {
			if k == "" || len(vs) == 0 || k == "nickname" {
				return nil, fmt.Errorf("policy %q: claim matcher %q needs values (and nickname may never be used)", r.Name, k)
			}
		}
		if len(r.Resources) == 0 {
			return nil, fmt.Errorf("policy %q: no resources", r.Name)
		}
		for _, res := range r.Resources {
			if err := CheckResource(res); err != nil {
				return nil, fmt.Errorf("policy %q: %w", r.Name, err)
			}
		}
		switch r.Scopes.Mode {
		case "":
			r.Scopes.Mode = ScopeStrict
		case ScopeStrict, ScopeSubset:
		default:
			return nil, fmt.Errorf("policy %q: unknown scope mode %q", r.Name, r.Scopes.Mode)
		}
		for _, s := range append(append([]string{}, r.Scopes.Allowed...), r.Scopes.Default...) {
			if p, err := wag.ParseScope(s); err != nil || len(p) != 1 {
				return nil, fmt.Errorf("policy %q: invalid scope %q", r.Name, s)
			}
		}
		for _, d := range r.Scopes.Default {
			if !contains(r.Scopes.Allowed, d) {
				return nil, fmt.Errorf("policy %q: default scope %q is not in allowed", r.Name, d)
			}
		}
		if r.TokenTTL == 0 {
			r.TokenTTL = DefaultTokenTTL
		}
		if r.TokenTTL < time.Second {
			return nil, fmt.Errorf("policy %q: token_ttl must be at least 1s", r.Name)
		}
		if r.TokenTTL > maxTTL {
			r.TokenTTL = maxTTL
		}
		e.rules = append(e.rules, &r)
	}
	return e, nil
}

// AllAgentsRules returns the names of rules that allow every agent of their
// registration, for a startup warning.
func (e *Engine) AllAgentsRules() []string {
	var out []string
	for _, r := range e.rules {
		if r.Match.AllAgents {
			out = append(out, r.Name)
		}
	}
	return out
}

// Rules returns the rules in evaluation order.
func (e *Engine) Rules() []*Rule { return e.rules }

// Rule returns the rule with the given name.
func (e *Engine) Rule(name string) (*Rule, bool) {
	for _, r := range e.rules {
		if r.Name == name {
			return r, true
		}
	}
	return nil, false
}

// CheckResource requires an absolute URI without fragment (RFC 8707).
func CheckResource(res string) error {
	if res == "" || strings.TrimSpace(res) != res {
		return errors.New("resource must be a non-empty URI without surrounding whitespace")
	}
	i := strings.Index(res, ":")
	if i <= 0 || strings.Contains(res, "#") || strings.ContainsAny(res, " \t\r\n") {
		return fmt.Errorf("resource %q must be an absolute URI without a fragment", res)
	}
	for j, c := range res[:i] {
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		other := (c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.'
		if !isAlpha && (j == 0 || !other) {
			return fmt.Errorf("resource %q must be an absolute URI", res)
		}
	}
	return nil
}

// Decide evaluates rules for a validated grant. scope is the request's scope
// parameter; scopePresent distinguishes absent from empty. Refusals are
// *wag.Error values.
func (e *Engine) Decide(g *wag.Grant, resource, scope string, scopePresent bool) (*Decision, error) {
	if resource == "" {
		return nil, &wag.Error{Code: wag.CodeInvalidTarget, Reason: wag.ReasonResourceMissing, Actor: wag.ActorPlatform,
			Description: "the resource parameter is required"}
	}
	if err := CheckResource(resource); err != nil {
		return nil, &wag.Error{Code: wag.CodeInvalidTarget, Reason: wag.ReasonResourceNotAllowed, Actor: wag.ActorPlatform,
			Description: "resource must be an absolute URI without a fragment"}
	}
	var requested []string
	if scopePresent {
		p, err := wag.ParseScope(scope)
		if err != nil {
			return nil, &wag.Error{Code: wag.CodeInvalidScope, Reason: wag.ReasonScopeNotAllowed, Actor: wag.ActorPlatform,
				Description: "scope parameter: " + err.Error()}
		}
		requested = p
	}

	agentMatched := false
	for _, r := range e.rules {
		if r.IsPerson() || r.Registration != g.Registration || !r.Match.matches(g) {
			continue
		}
		agentMatched = true
		if !contains(r.Resources, resource) {
			continue
		}
		scopes, err := r.grantScopes(g, requested, scopePresent)
		if err != nil {
			return nil, err
		}
		return &Decision{Rule: r, Resource: resource, Scopes: scopes, TTL: r.TokenTTL}, nil
	}
	if !agentMatched {
		return nil, &wag.Error{Code: wag.CodeInvalidGrant, Reason: wag.ReasonAgentNotAllowed, Actor: wag.ActorAdministrator,
			Description: "no policy allows this agent"}
	}
	return nil, &wag.Error{Code: wag.CodeInvalidTarget, Reason: wag.ReasonResourceNotAllowed, Actor: wag.ActorAdministrator,
		Description: "this agent may not obtain tokens for the requested resource"}
}

// grantScopes follows the shared contract (oauth-wag design section 4, step
// 17): requested scopes must be in the grant's scope claim (when it has any)
// and allowed by the rule; without a request, the grant's scopes that the
// rule allows are granted in grant order; with neither, the rule's default.
func (r *Rule) grantScopes(g *wag.Grant, requested []string, scopePresent bool) ([]string, error) {
	refuse := func(desc string) error {
		return &wag.Error{Code: wag.CodeInvalidScope, Reason: wag.ReasonScopeNotAllowed, Actor: wag.ActorAdministrator, Description: desc}
	}
	claim := g.Scope
	switch {
	case scopePresent && len(requested) > 0:
		var granted []string
		for _, s := range requested {
			if len(claim) > 0 && !contains(claim, s) {
				return nil, refuse("requested scope exceeds the scope asserted in the grant")
			}
			if contains(r.Scopes.Allowed, s) {
				granted = append(granted, s)
			} else if r.Scopes.Mode == ScopeStrict {
				return nil, refuse("a requested scope is not allowed for this agent")
			}
		}
		if len(granted) == 0 {
			return nil, refuse("none of the requested scopes is allowed for this agent")
		}
		return granted, nil
	case len(claim) > 0:
		var granted []string
		for _, s := range claim {
			if contains(r.Scopes.Allowed, s) {
				granted = append(granted, s)
			}
		}
		if len(granted) == 0 {
			return nil, refuse("none of the scopes asserted in the grant is allowed for this agent")
		}
		return granted, nil
	default:
		return append([]string(nil), r.Scopes.Default...), nil
	}
}

// Matches reports whether the rule's matcher selects the agent of g (the
// registration must also match). Used to re-check a policy recorded in a
// gateway access token.
func (r *Rule) Matches(g *wag.Grant) bool {
	return !r.IsPerson() && r.Registration == g.Registration && r.Match.matches(g)
}

// MatchesPerson reports whether a person rule selects this user and client
// of the identity provider. Used at issuance and to re-check a policy
// recorded in a gateway access token.
func (r *Rule) MatchesPerson(idp, user, client string) bool {
	m := &r.Match
	return r.IsPerson() && r.IdentityProvider == idp && user != "" && client != "" &&
		(m.AllUsers || contains(m.Users, user)) &&
		(len(m.Clients) == 0 || contains(m.Clients, client))
}

// DecidePerson evaluates person rules for a verified ID-JAG: the person's
// identity provider, local user name and the authenticated client. scopes
// are what the ID-JAG verifier granted (the grant's scopes as narrowed by
// the identity provider's policy and the request); requested says whether
// the request carried a scope parameter, in which case every scope must be
// allowed by the rule (strict) or the allowed subset is granted (subset).
func (e *Engine) DecidePerson(idp, user, client, resource string, scopes []string, requested bool) (*Decision, error) {
	if resource == "" {
		return nil, &wag.Error{Code: wag.CodeInvalidTarget, Reason: wag.ReasonResourceMissing, Actor: wag.ActorClient,
			Description: "the resource parameter is required"}
	}
	if err := CheckResource(resource); err != nil {
		return nil, &wag.Error{Code: wag.CodeInvalidTarget, Reason: wag.ReasonResourceNotAllowed, Actor: wag.ActorClient,
			Description: "resource must be an absolute URI without a fragment"}
	}
	matched := false
	for _, r := range e.rules {
		if !r.MatchesPerson(idp, user, client) {
			continue
		}
		matched = true
		if !contains(r.Resources, resource) {
			continue
		}
		g := &wag.Grant{Scope: scopes}
		granted, err := r.grantScopes(g, scopes, requested && len(scopes) > 0)
		if err != nil {
			we := wag.AsError(err)
			we.Code, we.Actor = wag.CodeAccessDenied, wag.ActorAdministrator
			if requested {
				we.Code = wag.CodeInvalidScope
			}
			return nil, we
		}
		return &Decision{Rule: r, Resource: resource, Scopes: granted, TTL: r.TokenTTL}, nil
	}
	if !matched {
		return nil, &wag.Error{Code: wag.CodeAccessDenied, Reason: wag.ReasonAgentNotAllowed, Actor: wag.ActorAdministrator,
			Description: "no policy allows this user with this client"}
	}
	return nil, &wag.Error{Code: wag.CodeInvalidTarget, Reason: wag.ReasonResourceNotAllowed, Actor: wag.ActorAdministrator,
		Description: "this user may not obtain tokens for the requested resource"}
}

func (m *Match) matches(g *wag.Grant) bool {
	if m.AllAgents {
		return true
	}
	if !m.hasNarrow {
		return false
	}
	if len(m.Workspace) > 0 && (g.Workspace == "" || !contains(m.Workspace, g.Workspace)) {
		return false
	}
	if len(m.AgentID) > 0 && (g.AgentID == "" || !contains(m.AgentID, g.AgentID)) {
		return false
	}
	if len(m.Subject) > 0 && !contains(m.Subject, g.Subject) {
		return false
	}
	if len(m.SubPrefix) > 0 {
		ok := false
		for _, p := range m.SubPrefix {
			if strings.HasPrefix(g.Subject, p) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if len(m.AudTenant) > 0 && (g.AudTenant == "" || !contains(m.AudTenant, g.AudTenant)) {
		return false
	}
	for name, vals := range m.Claims {
		if !claimMatches(g, name, vals) {
			return false
		}
	}
	return true
}

// claimMatches accepts a string claim equal to one of vals, or an array of
// strings containing one of vals (e.g. "roles": ["databases-team"]).
func claimMatches(g *wag.Grant, name string, vals []string) bool {
	if v, ok := g.StringClaim(name); ok {
		return contains(vals, v)
	}
	raw, ok := g.Claims[name]
	if !ok {
		return false
	}
	var arr []string
	if err := json.Unmarshal(raw, &arr); err != nil {
		return false
	}
	for _, v := range arr {
		if contains(vals, v) {
			return true
		}
	}
	return false
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
