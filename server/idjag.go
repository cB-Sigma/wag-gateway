package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/cB-Sigma/oauth-wag/go/idjag"

	"github.com/cB-Sigma/wag-gateway/backend"
	"github.com/cB-Sigma/wag-gateway/people"
	"github.com/cB-Sigma/wag-gateway/wag"
)

// tokenIDJAG serves an ID-JAG: a client acting for a person. Order: client
// authentication; the ID-JAG checks (which refuse a missing client before
// reading the assertion); rate limit; the person's link to a local user;
// resource; gateway policy; then the grant's jti is spent and the backend
// issues the token.
func (s *Server) tokenIDJAG(w http.ResponseWriter, r *http.Request, form url.Values, log *slog.Logger, start time.Time) {
	refuse := func(e *wag.Error, basic bool) {
		if e.Code == wag.CodeInvalidClient && basic {
			w.Header().Set("WWW-Authenticate", `Basic realm="token"`)
		}
		s.refuse(w, log, e, start)
	}
	if s.cfg.IDJAG == nil {
		refuse(&wag.Error{Code: wag.CodeInvalidGrant, Reason: wag.ReasonTypInvalid, Actor: wag.ActorPlatform,
			Description: "this authorization server does not accept identity assertion grants (ID-JAG)"}, false)
		return
	}
	denied := deniedPerson
	baseReq := func(clientID *string) idjag.Request {
		rq := idjag.Request{
			ClientID:   clientID,
			Resource:   form.Get("resource"),
			ActorToken: form.Has("actor_token") || form.Has("actor_token_type"),
			DPoP:       r.Header.Get("DPoP") != "",
		}
		if len(wag.SplitScope(form.Get("scope"))) > 0 {
			sc := form.Get("scope")
			rq.Scope = &sc
		}
		return rq
	}
	// A client named by a metadata document is fetched only after its
	// ID-JAG verifies for that client_id, so no one can make the gateway
	// fetch documents (or spend the fetch limit) without a grant an identity
	// provider issued to that client. Check does not spend the grant.
	precheck := func(ctx context.Context, clientID string) *wag.Error {
		_, err := s.cfg.IDJAG.Check(ctx, form.Get("assertion"), baseReq(&clientID))
		if err == nil {
			return nil
		}
		// The caller is not authenticated yet: say nothing about the grant
		// (which identity providers are trusted, why it failed, whether an
		// identity provider's keys are unreachable). The reason is logged
		// here, with the claimed client.
		e := wag.AsError(wag.FromIDJAG(err))
		level := slog.LevelInfo
		if e.Code == wag.CodeServerError || e.Code == wag.CodeTemporarilyUnavailable {
			level = slog.LevelError
		}
		log.Log(ctx, level, "ID-JAG refused before the client's document was fetched", "claimed_client", clientID,
			"grant_error", e.Code, "grant_reason", string(e.Reason), "grant_description", e.Description, "cause", errString(e.Err))
		return &wag.Error{Code: wag.CodeInvalidClient, Reason: wag.ReasonClientAuthFailed, Actor: wag.ActorClient,
			Description: "client authentication failed", Err: fmt.Errorf("grant refused before the client document was fetched (%s)", e.Reason)}
	}
	auth, werr := s.cfg.Clients.AuthenticateWith(r.Context(), r, form, precheck)
	if werr != nil {
		refuse(werr, auth.basic)
		return
	}
	req := baseReq(auth.clientID)
	res, err := s.cfg.IDJAG.Check(r.Context(), form.Get("assertion"), req)
	err = wag.FromIDJAG(err)
	if err != nil {
		refuse(denied(wag.AsError(err)), auth.basic)
		return
	}
	// Bounds the gateway keeps on top of go/idjag: a subject as long as a
	// WAG's may be, and scopes in RFC 6749 syntax.
	if len(res.User.Subject) > wag.MaxSubjectBytes {
		refuse(wag.IDJAGGrantError(wag.ReasonClaimInvalid, "sub is too long"), auth.basic)
		return
	}
	if res.Scope != "" {
		if _, err := wag.ParseScope(res.Scope); err != nil {
			refuse(wag.IDJAGGrantError(wag.ReasonClaimInvalid, "scope is not a valid scope string"), auth.basic)
			return
		}
	}
	log = log.With("identity_provider", res.Registration, "client", res.ClientID, "jti_sha256", hashJTI(res.JTI))

	if !s.allow("idjag:" + res.Registration) {
		w.Header().Set("Retry-After", "1")
		refuse(&wag.Error{Code: wag.CodeTemporarilyUnavailable, Reason: wag.ReasonInternal,
			Description: "too many token requests for this identity provider; retry later"}, false)
		return
	}

	// The resource is chosen before the person is looked up, so these
	// refusals read the same whether or not the person is linked.
	var resource string
	switch len(res.Resources) {
	case 1:
		resource = res.Resources[0]
	case 0:
		resource = s.cfg.IDJAGDefaultResource[res.Registration]
	default:
		refuse(&wag.Error{Code: wag.CodeInvalidTarget, Reason: wag.ReasonResourceMissing, Actor: wag.ActorClient,
			Description: "the grant names several resources; send the resource parameter to choose one"}, false)
		return
	}
	if resource == "" {
		refuse(&wag.Error{Code: wag.CodeInvalidTarget, Reason: wag.ReasonResourceMissing, Actor: wag.ActorClient,
			Description: "the resource parameter is required"}, false)
		return
	}

	user, emailLink, err := s.cfg.People.ResolveLink(res)
	if err != nil {
		refuse(denied(&wag.Error{Code: wag.CodeAccessDenied, Reason: wag.ReasonUserUnknown, Actor: wag.ActorAdministrator,
			Description: "the person is not linked to a local user"}), false)
		return
	}
	log = log.With("user", user.Name)

	dec, err := s.cfg.Policy.DecidePerson(res.Registration, user.Name, res.ClientID, resource, wag.SplitScope(res.Scope), req.Scope != nil)
	if err != nil {
		// Every policy refusal (scope included) reads like an unlinked
		// person's, so a client cannot tell who is linked.
		e := wag.AsError(err)
		if e.Code == wag.CodeInvalidScope || e.Code == wag.CodeInvalidTarget {
			e.Code, e.Actor = wag.CodeAccessDenied, wag.ActorAdministrator
		}
		refuse(denied(e), false)
		return
	}
	log = log.With("policy", dec.Rule.Name, "resource", dec.Resource, "backend", dec.Rule.Backend)

	log, e := s.external(r.Context(), log, dec, personSubject(res, user.Name, emailLink), "id-jag", user)
	if e != nil {
		refuse(denied(e), false)
		return
	}
	if err := s.cfg.IDJAG.Consume(r.Context(), res); err != nil {
		refuse(wag.AsError(wag.FromIDJAG(err)), false)
		return
	}
	b := s.cfg.Backends[dec.Rule.Backend]
	if !backend.SupportsPeople(b) || backend.UsesSubjectToken(b) { // configuration prevents this
		refuse(&wag.Error{Code: wag.CodeServerError, Reason: wag.ReasonInternal, Description: "token issuance failed",
			Err: fmt.Errorf("backend %s does not issue tokens for people", dec.Rule.Backend)}, false)
		return
	}
	bctx, cancel := context.WithTimeout(r.Context(), s.cfg.BackendTimeout)
	defer cancel()
	tok, err := b.Issue(bctx, &backend.Request{
		Person:   personOf(res, user, emailLink),
		Policy:   dec.Rule.Name,
		Resource: dec.Resource, Scopes: dec.Scopes, TTL: dec.TTL, Params: dec.Rule.Params,
	})
	if err != nil {
		e := backend.ToOAuth(err)
		if e.Reason == wag.ReasonAgentNotAllowed {
			e.Description = "the downstream identity system refused the token request"
		}
		refuse(e, false)
		return
	}
	resp, werr := s.response(log, tok, dec.TTL, dec.Scopes)
	if werr != nil {
		refuse(werr, false)
		return
	}
	if tok.Principal != "" {
		// The downstream identity the token acts as (e.g. a service account).
		log = log.With("principal", tok.Principal)
	}
	log.Info("token issued", "audit", fmt.Sprintf("person %s via client %s", user.Name, res.ClientID),
		"scope", resp.Scope, "expires_in", resp.ExpiresIn, "duration", time.Since(start))
	writeJSON(w, http.StatusOK, resp, "no-store")
}

// deniedPerson gives every "this person may not" refusal one description,
// so a client cannot learn whether a person is linked or which policies
// exist; the reason stays in the log.
func deniedPerson(e *wag.Error) *wag.Error {
	if e.Code == wag.CodeAccessDenied || e.Code == wag.CodeInvalidTarget && e.Actor == wag.ActorAdministrator {
		if e.Err != nil {
			e.Err = fmt.Errorf("%s: %w", e.Description, e.Err)
		} else {
			e.Err = errors.New(e.Description)
		}
		e.Code, e.Actor = wag.CodeAccessDenied, wag.ActorAdministrator
		e.Description = "this person may not obtain this token with this client"
	}
	return e
}

func personOf(res *idjag.Result, u *people.User, emailLink string) *backend.Person {
	return &backend.Person{
		User: u.Name, IdentityProvider: res.Registration, Issuer: res.User.Issuer, Tenant: res.User.Tenant,
		Subject: res.User.Subject, ClientID: res.ClientID, SSHPrincipals: slices.Clone(u.SSHPrincipals),
		EmailLink: emailLink,
	}
}

// grantProfiles lists the grant profiles this server accepts.
func (s *Server) grantProfiles() []string {
	p := []string{wag.GrantWAG}
	if s.cfg.IDJAG != nil {
		p = append(p, wag.GrantIDJAG)
	}
	return p
}

// authMetadata adds the client authentication members for ID-JAG clients.
func (s *Server) authMetadata(m map[string]any) map[string]any {
	if s.cfg.Clients == nil {
		return m
	}
	methods := s.cfg.Clients.Methods()
	auth, _ := m["token_endpoint_auth_methods_supported"].([]string)
	m["token_endpoint_auth_methods_supported"] = append(slices.Clone(auth), methods...)
	if algs := s.cfg.Clients.Algorithms(); len(algs) > 0 {
		m["token_endpoint_auth_signing_alg_values_supported"] = algs
	}
	return m
}
