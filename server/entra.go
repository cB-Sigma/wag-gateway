package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/cB-Sigma/wag-gateway/backend"
	"github.com/cB-Sigma/wag-gateway/entrapeople"
	"github.com/cB-Sigma/wag-gateway/wag"
)

// RFC 8693 values.
const (
	GrantTypeTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
	TokenTypeAccessToken   = "urn:ietf:params:oauth:token-type:access_token"
	TokenTypeIDToken       = "urn:ietf:params:oauth:token-type:id_token"
)

// tokenEntra serves an RFC 8693 token exchange whose subject_token is the
// Entra access token of a person signed in with Entra, presented by an
// authenticated client. Order: client authentication; request shape; the
// Entra token's checks; the calling Entra application (azp) must be bound to
// the authenticated client; rate limits; target; the person's link to a
// local user; gateway policy; external policy; then the backend (Entra
// on-behalf-of, or any backend for people). Nothing is single-use: an Entra
// access token is a reusable bearer token.
func (s *Server) tokenEntra(w http.ResponseWriter, r *http.Request, form url.Values, log *slog.Logger, start time.Time) {
	refuse := func(e *wag.Error, basic bool) {
		if e.Code == wag.CodeInvalidClient && basic {
			w.Header().Set("WWW-Authenticate", `Basic realm="token"`)
		}
		s.refuse(w, log, e, start)
	}
	invalid := func(r wag.Reason, desc string) *wag.Error {
		return &wag.Error{Code: wag.CodeInvalidRequest, Reason: r, Actor: wag.ActorClient, Description: desc}
	}
	// Registered clients only: a metadata-document client is never fetched
	// for a token exchange (no precheck).
	auth, werr := s.cfg.Clients.AuthenticateWith(r.Context(), r, form, nil)
	if werr != nil {
		refuse(werr, auth.basic)
		return
	}
	if auth.clientID == nil {
		refuse(&wag.Error{Code: wag.CodeInvalidClient, Reason: wag.ReasonClientAuthRequired, Actor: wag.ActorClient,
			Description: "client authentication is required for a token exchange"}, false)
		return
	}
	client := *auth.clientID
	log = log.With("client", client)

	switch {
	case form.Has("actor_token") || form.Has("actor_token_type"):
		refuse(invalid(wag.ReasonActorTokenUnsupported, "actor_token is not supported"), false)
		return
	case r.Header.Get("DPoP") != "":
		refuse(invalid(wag.ReasonDPoPUnsupported, "DPoP is not supported"), false)
		return
	case form.Get("subject_token_type") == TokenTypeIDToken:
		refuse(invalid(wag.ReasonMalformed, "ID tokens are not accepted; send the person's Entra access token for this gateway"), false)
		return
	case form.Get("subject_token_type") != TokenTypeAccessToken:
		refuse(invalid(wag.ReasonMalformed, "subject_token_type must be "+TokenTypeAccessToken), false)
		return
	case form.Get("subject_token") == "":
		refuse(invalid(wag.ReasonMalformed, "subject_token is required"), false)
		return
	case form.Has("requested_token_type") && form.Get("requested_token_type") != TokenTypeAccessToken:
		refuse(invalid(wag.ReasonMalformed, "requested_token_type must be "+TokenTypeAccessToken), false)
		return
	}
	target := form.Get("resource")
	if aud := form.Get("audience"); aud != "" {
		if target != "" && target != aud {
			refuse(&wag.Error{Code: wag.CodeInvalidTarget, Reason: wag.ReasonResourceMismatch, Actor: wag.ActorClient,
				Description: "resource and audience name different targets; send one"}, false)
			return
		}
		target = aud
	}
	if target == "" {
		refuse(&wag.Error{Code: wag.CodeInvalidTarget, Reason: wag.ReasonResourceMissing, Actor: wag.ActorClient,
			Description: "the resource (or audience) parameter is required"}, false)
		return
	}

	res, err := s.cfg.Entra.Verify(r.Context(), form.Get("subject_token"))
	if err != nil {
		e := wag.AsError(err)
		log.Info("Entra subject token refused", "claimed_issuer", safeLog(entrapeople.UnverifiedIssuer(form.Get("subject_token"))))
		refuse(e, false)
		return
	}
	t := res.Tenant
	log = log.With("identity_provider", t.Name, "entra_tid", res.TID, "entra_oid", res.OID, "entra_azp", res.Azp,
		"entra_azpacr", res.AzpACR, "uti_sha256", res.UTIHash)

	// The calling Entra application must be bound to this client: a client
	// can't present tokens other applications obtained.
	if bound := t.Clients[res.Azp]; bound == "" || bound != client {
		refuse(deniedPerson(&wag.Error{Code: wag.CodeAccessDenied, Reason: wag.ReasonClientMismatch, Actor: wag.ActorAdministrator,
			Description: fmt.Sprintf("the calling Entra application is bound to client %q, not this one", bound)}), false)
		return
	}

	if !s.allow("entra:" + t.Name) {
		w.Header().Set("Retry-After", "1")
		refuse(&wag.Error{Code: wag.CodeTemporarilyUnavailable, Reason: wag.ReasonInternal,
			Description: "too many token requests for this identity provider; retry later"}, false)
		return
	}
	if !s.people.allow(t.Name+"\x00"+res.TID+"\x00"+res.OID+"\x00"+client, t.RatePerSecond, t.RateBurst) {
		w.Header().Set("Retry-After", "1")
		refuse(&wag.Error{Code: wag.CodeTemporarilyUnavailable, Reason: wag.ReasonInternal,
			Description: "too many token requests for this person and client; retry later"}, false)
		return
	}

	email := ""
	if t.TrustEmail && res.EmailVerified {
		email = res.Email
	}
	user, emailLink, err := s.cfg.People.ResolveSubject(t.Name, res.OID, email, res.EmailVerified)
	if err != nil {
		refuse(deniedPerson(&wag.Error{Code: wag.CodeAccessDenied, Reason: wag.ReasonUserUnknown, Actor: wag.ActorAdministrator,
			Description: "the person is not linked to a local user"}), false)
		return
	}
	log = log.With("user", user.Name)

	scope := form.Get("scope")
	dec, err := s.cfg.Policy.DecidePerson(t.Name, user.Name, client, target, wag.SplitScope(scope), len(wag.SplitScope(scope)) > 0)
	if err != nil {
		e := wag.AsError(err)
		if e.Code == wag.CodeInvalidScope || e.Code == wag.CodeInvalidTarget {
			e.Code, e.Actor = wag.CodeAccessDenied, wag.ActorAdministrator
		}
		refuse(deniedPerson(e), false)
		return
	}
	log = log.With("policy", dec.Rule.Name, "resource", dec.Resource, "backend", dec.Rule.Backend)

	log, e := s.external(r.Context(), log, dec, entraPersonSubject(res, client, user.Name), "entra-obo")
	if e != nil {
		refuse(deniedPerson(e), false)
		return
	}
	b := s.cfg.Backends[dec.Rule.Backend]
	if !backend.SupportsPeople(b) { // configuration prevents this
		refuse(&wag.Error{Code: wag.CodeServerError, Reason: wag.ReasonInternal, Description: "token issuance failed",
			Err: fmt.Errorf("backend %s does not issue tokens for people", dec.Rule.Backend)}, false)
		return
	}
	req := &backend.Request{
		Person: &backend.Person{User: user.Name, IdentityProvider: t.Name, Issuer: res.Issuer, Tenant: res.TID,
			Subject: res.OID, ClientID: client, SSHPrincipals: slices.Clone(user.SSHPrincipals), EmailLink: emailLink},
		Policy:   dec.Rule.Name,
		Resource: dec.Resource, Scopes: dec.Scopes, TTL: dec.TTL, Params: dec.Rule.Params,
	}
	if backend.UsesSubjectToken(b) {
		// Only the on-behalf-of backend ever sees the person's token.
		req.SubjectToken, req.SubjectTokenExpiry = form.Get("subject_token"), res.Expiry
	}
	bctx, cancel := context.WithTimeout(r.Context(), s.cfg.BackendTimeout)
	defer cancel()
	tok, err := b.Issue(bctx, req)
	if err != nil {
		var cc *backend.ClaimsChallenge
		if errors.As(err, &cc) {
			// Conditional Access: the person must sign in again with these
			// claims. Relayed once; the gateway never retries.
			w.Header().Set("WWW-Authenticate", cc.Header())
			refuse(&wag.Error{Code: "insufficient_claims", Reason: "claims_challenge", HTTPStatus: http.StatusUnauthorized,
				Description: "Entra requires the person to satisfy a Conditional Access policy; acquire a new token with the claims in WWW-Authenticate and retry",
				Err:         err}, false)
			return
		}
		oe := backend.ToOAuth(err)
		if oe.Reason == wag.ReasonAgentNotAllowed {
			oe.Description = "the downstream identity system refused this request"
		}
		refuse(oe, false)
		return
	}
	resp, werr := s.response(log, tok, dec.TTL, dec.Scopes)
	if werr != nil {
		refuse(werr, false)
		return
	}
	// RFC 8693 section 2.2.1: issued_token_type is required.
	if resp.IssuedTokenType == "" {
		resp.IssuedTokenType = TokenTypeAccessToken
	}
	if tok.Principal != "" {
		log = log.With("principal", tok.Principal)
	}
	if tok.DownstreamRequestID != "" {
		log = log.With("downstream_request_id", tok.DownstreamRequestID)
	}
	log.Info("token issued", "audit", fmt.Sprintf("person %s via client %s", user.Name, client),
		"target", dec.Resource, "scope", resp.Scope, "expires_in", resp.ExpiresIn, "duration", time.Since(start))
	writeJSON(w, http.StatusOK, resp, "no-store")
}

// safeLog bounds an unverified value for the log.
func safeLog(s string) string {
	if len(s) > 200 {
		s = s[:200]
	}
	return safe(s)
}

func safe(s string) string {
	out := make([]rune, 0, len(s))
	for _, r := range s {
		if r >= 0x20 && r != 0x7f {
			out = append(out, r)
		}
	}
	return string(out)
}

// personLimiter limits token exchanges per person and client. The map is
// bounded: when it is full it starts over (limits restart).
type personLimiter struct {
	mu sync.Mutex
	m  map[string]*rate.Limiter
}

func (p *personLimiter) allow(key string, perSecond float64, burst int) bool {
	if perSecond <= 0 {
		return true
	}
	if burst <= 0 {
		burst = 1
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.m == nil || len(p.m) >= 50_000 {
		p.m = map[string]*rate.Limiter{}
	}
	l := p.m[key]
	if l == nil {
		l = rate.NewLimiter(rate.Limit(perSecond), burst)
		p.m[key] = l
	}
	return l.Allow()
}
