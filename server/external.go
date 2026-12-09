package server

import (
	"context"
	"log/slog"
	"time"

	"github.com/cB-Sigma/oauth-wag/go/idjag"

	"github.com/cB-Sigma/wag-gateway/entrapeople"
	"github.com/cB-Sigma/wag-gateway/extpolicy"
	"github.com/cB-Sigma/wag-gateway/policy"
	"github.com/cB-Sigma/wag-gateway/wag"
)

// external asks the rule's external policy decision point, if it has one,
// after the gateway's own rules have allowed the request. It returns a
// refusal unless the PDP explicitly allows; every failure is a refusal.
// The decision is added to the log.
func (s *Server) external(ctx context.Context, log *slog.Logger, dec *policy.Decision, subject extpolicy.Entity, grant string) (*slog.Logger, *wag.Error) {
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
		Subject: subject,
		Action:  extpolicy.Action{Name: extpolicy.ActionIssueCredential},
		Resource: extpolicy.Entity{Type: "resource", ID: dec.Resource,
			Properties: map[string]any{"backend": dec.Rule.Backend, "policy": dec.Rule.Name}},
		Context: map[string]any{
			"grant_type": grant, "scopes": nonNil(dec.Scopes), "token_ttl": int64(dec.TTL / time.Second),
			"time": time.Now().UTC().Format(time.RFC3339),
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

// entraPersonSubject describes a person signed in with Entra (and the client
// acting for them).
func entraPersonSubject(res *entrapeople.Result, client, user string) extpolicy.Entity {
	return extpolicy.Entity{Type: "user", ID: user, Properties: map[string]any{
		"identity_provider": res.Tenant.Name, "client_id": client, "tenant": res.TID,
		"entra_oid": res.OID, "entra_azp": res.Azp,
	}}
}

// personSubject describes a person (and the client acting for them).
func personSubject(res *idjag.Result, user string) extpolicy.Entity {
	props := map[string]any{"identity_provider": res.Registration, "client_id": res.ClientID}
	if res.User.Tenant != "" {
		props["tenant"] = res.User.Tenant
	}
	return extpolicy.Entity{Type: "user", ID: user, Properties: props}
}
