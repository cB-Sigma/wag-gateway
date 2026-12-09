package server

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/cB-Sigma/oauth-wag/go/idjag"

	"github.com/cB-Sigma/wag-gateway/backend"
	jwtbackend "github.com/cB-Sigma/wag-gateway/backend/jwt"
	"github.com/cB-Sigma/wag-gateway/entrapeople"
	"github.com/cB-Sigma/wag-gateway/extpolicy"
	"github.com/cB-Sigma/wag-gateway/people"
	"github.com/cB-Sigma/wag-gateway/policy"
	"github.com/cB-Sigma/wag-gateway/sshcert"
	"github.com/cB-Sigma/wag-gateway/wag"
)

// external asks the rule's external policy decision point, if it has one,
// after the gateway's own rules have allowed the request. It returns a
// refusal unless the PDP explicitly allows; every failure is a refusal.
// The decision is added to the log.
//
// The question carries everything that decides what is issued: the
// subject, the resource exactly as the token will name it, the scopes and
// lifetime the policy grants, the backend and the policy's params (the
// role, service account, Vault policies, scope and so on the credential is
// issued with) and, for a policy's SSH resource, the principals and
// certificate lifetime /ssh/sign may use. A cached allow is reused only for
// an identical question. person is the local user for a person's request
// (nil for an agent).
func (s *Server) external(ctx context.Context, log *slog.Logger, dec *policy.Decision, subject extpolicy.Entity, grant string, person *people.User) (*slog.Logger, *wag.Error) {
	name := dec.Rule.ExternalPolicy
	if name == "" {
		return log, nil
	}
	pdp := s.cfg.ExternalPolicies[name]
	var d extpolicy.Decision
	deny := func(reason string, err error) *wag.Error {
		// The caller logs the refusal once, with these fields.
		log = log.With("external_policy", name, "external_decision", reason, "external_request_id", d.RequestID)
		code := wag.CodeInvalidGrant
		if grant == "id-jag" || grant == "entra-obo" {
			// The same answer as any other refusal for a person, so it
			// does not tell the client whether the person is linked.
			code = wag.CodeAccessDenied
		} else if d.Unavailable {
			// The grant is still good: the agent may retry it.
			return &wag.Error{Code: wag.CodeTemporarilyUnavailable, Reason: wag.ReasonInternal, Actor: wag.ActorAdministrator,
				Description: "the external policy could not be reached; retry later", Err: err}
		}
		return &wag.Error{Code: code, Reason: wag.ReasonAgentNotAllowed, Actor: wag.ActorAdministrator,
			Description: "the external policy does not allow this request", Err: err}
	}
	if pdp == nil { // configuration prevents this
		e := deny("missing", nil)
		return log, e
	}
	req := &extpolicy.Request{
		Subject:  subject,
		Action:   extpolicy.Action{Name: extpolicy.ActionIssueCredential},
		Resource: extpolicy.Entity{Type: "resource", ID: dec.Resource, Properties: resourceProps(dec, person)},
		Context: map[string]any{
			"grant_type": grant, "scopes": nonNil(dec.Scopes), "token_ttl": int64(dec.TTL / time.Second),
			"max_token_ttl": int64(s.maxTTL(dec) / time.Second), "time": time.Now().UTC().Format(time.RFC3339),
		},
	}
	d = pdp.Decide(ctx, req)
	switch {
	case d.Err != nil:
		e := deny("error", d.Err)
		return log, e
	case !d.Allowed:
		e := deny("deny", nil)
		return log, e
	}
	return log.With("external_policy", name, "external_decision", "allow", "external_cached", d.Cached,
		"external_request_id", d.RequestID), nil
}

// maxTTL is the longest lifetime the credential may have: the policy's
// token_ttl, or the downstream cap for a backend whose downstream system
// sets the lifetime.
func (s *Server) maxTTL(dec *policy.Decision) time.Duration {
	if b := s.cfg.Backends[dec.Rule.Backend]; b != nil && backend.LifetimeSetDownstream(b) && s.cfg.MaxDownstreamTTL > dec.TTL {
		return s.cfg.MaxDownstreamTTL
	}
	return dec.TTL
}

// resourceProps describes what the credential is issued with.
func resourceProps(dec *policy.Decision, person *people.User) map[string]any {
	params := map[string]string{}
	for k, v := range dec.Rule.Params {
		params[k] = v
	}
	props := map[string]any{"backend": dec.Rule.Backend, "policy": dec.Rule.Name, "params": params}
	if res := dec.Rule.Params["ssh_resource"]; res != "" && res == dec.Resource {
		// The most /ssh/sign will sign: a request there can only narrow the
		// principals, and the lifetime is the policy's.
		list := strings.Split(dec.Rule.Params["ssh_principals"], ",")
		if person != nil {
			list = person.SSHPrincipals
		}
		var principals []string // in order, without duplicates, as /ssh/sign signs them
		for _, p := range list {
			if p = strings.TrimSpace(p); p != "" && !slices.Contains(principals, p) {
				principals = append(principals, p)
			}
		}
		ttl := sshcert.DefaultTTL
		if d, err := time.ParseDuration(dec.Rule.Params["ssh_ttl"]); err == nil {
			ttl = d
		}
		props["ssh_principals"] = nonNil(principals)
		props["ssh_ttl"] = int64(ttl / time.Second)
	}
	return props
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// agentSubject describes the agent of a WAG to a PDP.
func agentSubject(g *wag.Grant) extpolicy.Entity {
	props := map[string]any{"issuer": g.Agent.Issuer, "registration": g.Registration}
	for k, v := range map[string]string{"tenant": g.Agent.Tenant, "workspace": g.Workspace, "agent_id": g.AgentID,
		"platform": g.Platform, "aud_tenant": g.AudTenant} {
		if v != "" {
			props[k] = v
		}
	}
	return extpolicy.Entity{Type: "agent", ID: g.Registration + ":" + g.Agent.Subject, Properties: props}
}

// personProps describes a person: the local user's identity provider, the
// client acting for them, and their identity at the identity provider. The
// same fields are sent at issuance and at /ssh/sign. How the user was
// linked is given (linked_by), never the email address or anything derived
// from it.
func personProps(idp, client, tenant, issuer, subject string, byEmail bool) map[string]any {
	props := map[string]any{"identity_provider": idp, "client_id": client,
		"idp_issuer": issuer, "idp_subject": subject, "linked_by": "subject"}
	if byEmail {
		props["linked_by"] = "email"
	}
	if tenant != "" {
		props["tenant"] = tenant
	}
	return props
}

// entraPersonSubject describes a person signed in with Entra (and the client
// acting for them). entra_oid repeats idp_subject; entra_azp, the
// application the person signed in to, is known only at issuance.
func entraPersonSubject(res *entrapeople.Result, client, user, emailLink string) extpolicy.Entity {
	props := personProps(res.Tenant.Name, client, res.TID, res.Issuer, res.OID, emailLink != "")
	props["entra_oid"], props["entra_azp"] = res.OID, res.Azp
	return extpolicy.Entity{Type: "user", ID: user, Properties: props}
}

// personSubject describes a person with an ID-JAG (and the client acting
// for them), so a decision for one identity is never reused for another
// linked to the same user.
func personSubject(res *idjag.Result, user string, emailLink string) extpolicy.Entity {
	return extpolicy.Entity{Type: "user", ID: user,
		Properties: personProps(res.Registration, res.ClientID, res.User.Tenant, res.User.Issuer, res.User.Subject, emailLink != "")}
}

// SSHExternal returns the /ssh/sign check: the rule's external policy, if
// any, is asked about the exact certificate (its principals and lifetime),
// so a certificate is never signed for anything the PDP has not allowed,
// whatever was asked when the access token was issued.
//
// isEntra reports whether an identity provider name is an entra_people
// tenant, so the subject and grant type match those sent at issuance.
func SSHExternal(pdps map[string]*extpolicy.Client, isEntra func(string) bool) func(ctx context.Context, rule *policy.Rule, c *jwtbackend.Claims,
	principals []string, ttl time.Duration) (string, bool) {
	return func(ctx context.Context, rule *policy.Rule, c *jwtbackend.Claims, principals []string, ttl time.Duration) (string, bool) {
		name := rule.ExternalPolicy
		if name == "" {
			return "", false
		}
		pdp := pdps[name]
		if pdp == nil { // configuration prevents this
			return "external policy " + name + " is missing", false
		}
		var subject extpolicy.Entity
		grant := "wag"
		switch {
		case c.WAG != nil:
			subject = agentSubject(&wag.Grant{
				Registration: c.WAG.Registration, Agent: wag.AgentKey{Issuer: c.WAG.Issuer, Subject: c.WAG.Subject, Tenant: c.WAG.Tenant},
				Workspace: c.WAG.Workspace, AgentID: c.WAG.AgentID, Platform: c.WAG.Platform, AudTenant: c.WAG.AudTenant,
			})
		case c.Person != nil:
			p := c.Person
			grant = "id-jag"
			props := personProps(p.IdentityProvider, p.ClientID, p.Tenant, p.Issuer, p.Subject, p.EmailLink != "")
			if isEntra != nil && isEntra(p.IdentityProvider) {
				grant = "entra-obo"
				props["entra_oid"] = p.Subject
			}
			subject = extpolicy.Entity{Type: "user", ID: p.User, Properties: props}
		default:
			return "the access token names neither an agent nor a person", false
		}
		params := map[string]string{}
		for k, v := range rule.Params {
			params[k] = v
		}
		d := pdp.Decide(ctx, &extpolicy.Request{
			Subject: subject,
			Action:  extpolicy.Action{Name: extpolicy.ActionSignSSHCertificate},
			Resource: extpolicy.Entity{Type: "resource", ID: c.Audience, Properties: map[string]any{
				"backend": rule.Backend, "policy": rule.Name, "params": params,
				"ssh_principals": nonNil(slices.Clone(principals)), "ssh_ttl": int64(ttl / time.Second),
			}},
			Context: map[string]any{"grant_type": grant, "time": time.Now().UTC().Format(time.RFC3339)},
		})
		switch {
		case d.Err != nil:
			return "external policy " + name + ": " + d.Err.Error(), d.Unavailable
		case !d.Allowed:
			return "external policy " + name + " does not allow this certificate", false
		}
		return "", false
	}
}
