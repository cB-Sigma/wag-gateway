// Package upstream exchanges an approved request for a token from another
// OAuth authorization server, such as Keycloak or Ory Hydra, with the
// gateway acting as a confidential client.
//
// Grants:
//
//   - "jwt_bearer" (default): the gateway re-signs a fresh, short assertion
//     under its own issuer (sub = "<registration>:<agent sub>" plus wag_*
//     claims; never the original WAG) and presents it with RFC 7523's
//     jwt-bearer grant. Keycloak (26.x JWT authorization grant) needs the
//     gateway registered as a trusted identity provider; Hydra needs a
//     jwt-bearer trust relationship for the gateway's issuer and key.
//   - "client_credentials": one shared identity for every admitted agent.
//     Per-agent attribution exists only in the gateway's logs.
//
// People (ID-JAG): with jwt_bearer, a person's assertion has
// sub = "person@<identity provider>:<user>" ('@' is in no registration,
// identity provider or user name, so it never equals an agent's
// "<registration>:<sub>"), subject_type "person", client_id and act.sub =
// the client acting for the person, and idjag_* claims. Agents' assertions
// carry subject_type "agent". Both share iss, key and aud: the upstream tells
// them apart only by sub (and subject_type).
//
// params.upstream_scope is a ceiling: the scope sent upstream is the granted
// scopes within it, and the token reports exactly what was sent (or what the
// upstream returned, which may not exceed it). A policy for people must set
// it, so a person's scope never falls back to the backend's default.
// client_credentials does not serve people (it cannot tell them apart).
//
// Client authentication: client_secret_basic, client_secret_post,
// private_key_jwt (signed with the gateway's key) or none.
package upstream

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/cB-Sigma/wag-gateway/backend"
	"github.com/cB-Sigma/wag-gateway/signing"
	"github.com/cB-Sigma/wag-gateway/wag"
)

// Grants and client authentication methods.
const (
	GrantJWTBearer         = "jwt_bearer"
	GrantClientCredentials = "client_credentials"

	AuthBasic         = "client_secret_basic"
	AuthPost          = "client_secret_post"
	AuthPrivateKeyJWT = "private_key_jwt"
	AuthNone          = "none"

	// ParamScope is the policy parameter that caps the scope sent upstream
	// for that policy: the granted scopes within it are sent (instead of
	// config.scope or all granted scopes). Policies for people must set it.
	ParamScope = "upstream_scope"
	// PersonSubjectPrefix starts the subject of a person's assertion.
	PersonSubjectPrefix = "person@"
)

// PersonSubject is the subject of a person's re-signed assertion:
// "person@<identity provider>:<local user>". The upstream links it to its
// own user (Keycloak: a federated identity link; Hydra: a trust relationship
// for that subject).
func PersonSubject(p *backend.Person) string {
	return PersonSubjectPrefix + p.IdentityProvider + ":" + p.User
}

// Config is the backend configuration.
type Config struct {
	TokenEndpoint string `yaml:"token_endpoint"`
	Grant         string `yaml:"grant"`
	ClientID      string `yaml:"client_id"`
	ClientAuth    string `yaml:"client_auth"`
	// ClientSecretFile holds the client secret (client_secret_*).
	ClientSecretFile string `yaml:"client_secret_file"`
	// Assertion settings for the jwt_bearer grant.
	Assertion Assertion `yaml:"assertion"`
	// SendResource adds the resource parameter (RFC 8707) upstream.
	SendResource bool `yaml:"send_resource"`
	// Scope overrides the scope sent upstream; default: the granted scopes.
	Scope string `yaml:"scope"`
	// Audience, if set, is sent as Keycloak's "audience" parameter.
	Audience string `yaml:"audience"`
	// AcceptDownstreamLifetime passes through tokens that outlive the
	// policy's token_ttl (bounded by the gateway's max_downstream_token_ttl).
	// Default false: configure the upstream client's token lifespan to at
	// most the policy's token_ttl, or such tokens are refused.
	AcceptDownstreamLifetime bool `yaml:"accept_downstream_lifetime"`
	// ExtraScopesAllowed are scopes the upstream may add to a request
	// capped by upstream_scope (Keycloak adds the client's default client
	// scopes, such as profile and email, to every token). Any other scope
	// not requested is refused. The token reports what the upstream
	// returned.
	ExtraScopesAllowed []string `yaml:"extra_scopes_allowed"`
}

// Assertion configures re-signed assertions.
type Assertion struct {
	// Audience of the assertion. Keycloak: the realm issuer URL; Hydra:
	// the token endpoint (default).
	Audience string `yaml:"audience"`
	// Lifetime default 60s, at most 5m.
	Lifetime time.Duration `yaml:"lifetime"`
	// Typ header; default "JWT".
	Typ string `yaml:"typ"`
}

// Backend calls an upstream token endpoint.
type Backend struct {
	name   string
	cfg    Config
	secret string
	issuer string
	keys   *signing.Keyset
	http   *http.Client
	now    func() time.Time
}

// New validates the configuration.
func New(name string, cfg Config, issuer string, keys *signing.Keyset, insecureHTTP bool) (*Backend, error) {
	u, err := url.Parse(cfg.TokenEndpoint)
	schemeOK := u != nil && (u.Scheme == "https" || (insecureHTTP && u.Scheme == "http"))
	if err != nil || u.Host == "" || !schemeOK {
		return nil, errors.New("upstream: token_endpoint must be an https URL")
	}
	if cfg.ClientID == "" {
		return nil, errors.New("upstream: client_id is required")
	}
	if cfg.Grant == "" {
		cfg.Grant = GrantJWTBearer
	}
	if cfg.Grant != GrantJWTBearer && cfg.Grant != GrantClientCredentials {
		return nil, fmt.Errorf("upstream: grant must be jwt_bearer or client_credentials (got %q)", cfg.Grant)
	}
	if cfg.ClientAuth == "" {
		cfg.ClientAuth = AuthBasic
	}
	b := &Backend{name: name, cfg: cfg, issuer: issuer, keys: keys, now: time.Now,
		http: &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	switch cfg.ClientAuth {
	case AuthBasic, AuthPost:
		if cfg.ClientSecretFile == "" {
			return nil, errors.New("upstream: client_secret_file is required for client_secret_basic/post")
		}
		raw, err := os.ReadFile(cfg.ClientSecretFile) //nolint:gosec // administrator-supplied path
		if err != nil {
			return nil, fmt.Errorf("upstream: client_secret_file: %w", err)
		}
		b.secret = strings.TrimSpace(string(raw))
		if b.secret == "" {
			return nil, errors.New("upstream: client secret is empty")
		}
	case AuthPrivateKeyJWT:
	case AuthNone:
		if cfg.Grant == GrantClientCredentials {
			return nil, errors.New("upstream: client_credentials needs client authentication")
		}
	default:
		return nil, fmt.Errorf("upstream: unknown client_auth %q", cfg.ClientAuth)
	}
	if (cfg.Grant == GrantJWTBearer || cfg.ClientAuth == AuthPrivateKeyJWT) && (keys == nil || issuer == "") {
		return nil, errors.New("upstream: the gateway's issuer and signing keys are required")
	}
	a := &b.cfg.Assertion
	if a.Audience == "" {
		a.Audience = cfg.TokenEndpoint
	}
	if a.Lifetime == 0 {
		a.Lifetime = 60 * time.Second
	}
	if a.Lifetime < 0 || a.Lifetime > 5*time.Minute {
		return nil, errors.New("upstream: assertion.lifetime must be between 0 and 5m")
	}
	if a.Typ == "" {
		a.Typ = "JWT"
	}
	for _, sc := range cfg.ExtraScopesAllowed {
		if v, err := wag.ParseScope(sc); err != nil || len(v) != 1 {
			return nil, fmt.Errorf("upstream: extra_scopes_allowed: %q is not one scope", sc)
		}
	}
	return b, nil
}

// Name implements backend.Backend.
func (b *Backend) Name() string { return b.name }

// LifetimeSetDownstream: with accept_downstream_lifetime, the upstream
// server sets the lifetime.
func (b *Backend) LifetimeSetDownstream() bool { return b.cfg.AcceptDownstreamLifetime }

// SupportsPeople implements backend.PeopleSupporter: only the jwt_bearer
// grant names the person upstream; client_credentials would give every
// person one shared identity.
func (b *Backend) SupportsPeople() bool { return b.cfg.Grant == GrantJWTBearer }

// PeopleParam names the policy parameter a policy for people must set, so a
// person's upstream scope is always chosen for people and never falls back
// to the agents' default (config.scope or the granted scopes).
func (b *Backend) PeopleParam() string { return ParamScope }

// CheckPolicy implements backend.PolicyChecker: upstream_scope is the only
// param (a typo such as upstream_scopes is refused) and a valid scope
// string. The configuration also checks it against the policy's scopes and,
// for agents' policies, config.scope (ConfigScope).
func (b *Backend) CheckPolicy(_ string, _ time.Duration, params map[string]string) error {
	for k := range params {
		if k != ParamScope {
			return fmt.Errorf("upstream: unknown param %q (only %s)", k, ParamScope)
		}
	}
	v, ok := params[ParamScope]
	if !ok {
		return nil
	}
	sc, err := wag.ParseScope(v)
	if err != nil || len(sc) == 0 {
		return fmt.Errorf("upstream: params.%s must be a non-empty scope string", ParamScope)
	}
	return nil
}

// ConfigScope returns the backend's configured scope (agents' default), as
// a list; nil when unset.
func (b *Backend) ConfigScope() []string { return strings.Fields(b.cfg.Scope) }

// ScopeWithin reports an error unless every scope of params.upstream_scope
// is in list (named what for the message). No upstream_scope: nil.
func ScopeWithin(params map[string]string, list []string, what string) error {
	for _, sc := range wag.SplitScope(params[ParamScope]) {
		if !slices.Contains(list, sc) {
			return fmt.Errorf("upstream: params.%s: scope %q is not in %s", ParamScope, sc, what)
		}
	}
	return nil
}

// DefaultsOverlap reports an error when a policy's non-empty default
// scopes share nothing with its upstream_scope: every request without a
// scope parameter would then be refused.
func DefaultsOverlap(params map[string]string, defaults []string) error {
	ceiling := wag.SplitScope(params[ParamScope])
	if len(ceiling) == 0 || len(defaults) == 0 {
		return nil
	}
	for _, d := range defaults {
		if slices.Contains(ceiling, d) {
			return nil
		}
	}
	return fmt.Errorf("upstream: params.%s shares no scope with the policy's scopes.default", ParamScope)
}

// scopeToSend returns the scopes to request upstream and whether they are
// capped by upstream_scope (the token then reports exactly these, unless
// the upstream returns a subset).
func (b *Backend) scopeToSend(req *backend.Request) ([]string, bool, error) {
	ceiling := wag.SplitScope(req.Params[ParamScope])
	switch {
	case len(ceiling) > 0:
		var sent []string
		for _, sc := range req.Scopes {
			if slices.Contains(ceiling, sc) && !slices.Contains(sent, sc) {
				sent = append(sent, sc)
			}
		}
		if len(sent) == 0 {
			// Every granted scope passed the policy, yet none may go to the
			// upstream: the policy allows (or the grant's scope claim
			// carries) scopes its upstream_scope does not cover. That is
			// the administrator's configuration to fix, not the client's.
			return nil, true, &wag.Error{Code: wag.CodeInvalidScope, Reason: wag.ReasonScopeNotAllowed, Actor: wag.ActorAdministrator,
				Description: "none of the granted scopes may be requested from the downstream identity system",
				Err:         fmt.Errorf("upstream: policy %q: granted %v, upstream_scope %v", req.Policy, req.Scopes, ceiling)}
		}
		return sent, true, nil
	case req.Person != nil:
		// Never the agents' default scope (configuration refuses such a
		// policy; this is the backstop).
		return nil, true, fmt.Errorf("upstream: policy %q for people does not set params.%s", req.Policy, ParamScope)
	case b.cfg.Scope != "":
		return strings.Fields(b.cfg.Scope), false, nil
	default:
		return req.Scopes, false, nil
	}
}

// Issue implements backend.Backend.
func (b *Backend) Issue(ctx context.Context, req *backend.Request) (*backend.Token, error) {
	if (req.Person == nil) == (req.Grant == nil) {
		return nil, errors.New("upstream: a request names exactly one agent or person")
	}
	if req.Person != nil && !b.SupportsPeople() {
		return nil, errors.New("upstream: the client_credentials grant does not issue tokens for people")
	}
	sent, capped, err := b.scopeToSend(req)
	if err != nil {
		return nil, err
	}
	scope := strings.Join(sent, " ")
	form := url.Values{}
	switch {
	case req.Person != nil:
		p := req.Person
		if p.User == "" || p.IdentityProvider == "" || p.ClientID == "" {
			return nil, errors.New("upstream: person request without user, identity provider or client")
		}
		now := b.now()
		c := map[string]any{
			"iss": b.issuer, "sub": PersonSubject(p), "aud": b.cfg.Assertion.Audience,
			"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(b.cfg.Assertion.Lifetime).Unix(), "jti": randomID(),
			"subject_type": "person", "client_id": p.ClientID, "act": map[string]string{"sub": p.ClientID},
			"idjag_identity_provider": p.IdentityProvider, "idjag_iss": p.Issuer, "idjag_sub": p.Subject,
			"idjag_user": p.User, "idjag_policy": req.Policy, "idjag_resource": req.Resource, "scope": scope,
		}
		if p.Tenant != "" {
			c["idjag_tenant"] = p.Tenant
		}
		if p.EmailLink != "" {
			c["idjag_email_link"] = p.EmailLink
		}
		a, err := b.keys.Sign(b.cfg.Assertion.Typ, c)
		if err != nil {
			return nil, err
		}
		form.Set("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer")
		form.Set("assertion", a)
	case b.cfg.Grant == GrantJWTBearer:
		g := req.Grant
		now := b.now()
		a, err := b.keys.Sign(b.cfg.Assertion.Typ, map[string]any{
			"iss": b.issuer, "sub": req.Registration + ":" + req.Agent.Subject, "aud": b.cfg.Assertion.Audience,
			"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(b.cfg.Assertion.Lifetime).Unix(), "jti": randomID(),
			"subject_type": "agent", "wag_iss": req.Agent.Issuer, "wag_sub": req.Agent.Subject, "wag_tenant": req.Agent.Tenant,
			"wag_workspace": g.Workspace, "wag_agent_id": g.AgentID, "wag_registration": req.Registration,
			"wag_policy": req.Policy,
		})
		if err != nil {
			return nil, err
		}
		form.Set("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer")
		form.Set("assertion", a)
	default:
		form.Set("grant_type", "client_credentials")
	}
	if scope != "" {
		form.Set("scope", scope)
	}
	if b.cfg.SendResource {
		form.Set("resource", req.Resource)
	}
	if b.cfg.Audience != "" {
		form.Set("audience", b.cfg.Audience)
	}
	hreq, err := b.request(ctx, form)
	if err != nil {
		return nil, err
	}
	resp, err := b.http.Do(hreq)
	if err != nil {
		return nil, backend.Temporary(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, backend.Temporary(err)
	}
	var out struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int64  `json:"expires_in"`
		Scope       string `json:"scope"`
		Error       string `json:"error"`
	}
	_ = json.Unmarshal(body, &out)
	if resp.StatusCode != http.StatusOK {
		err := fmt.Errorf("upstream: %s: status %d %s", hreq.URL.Host, resp.StatusCode, out.Error)
		switch {
		case resp.StatusCode == 400 || resp.StatusCode == 401 || resp.StatusCode == 403:
			return nil, backend.Refused(err)
		case resp.StatusCode >= 500 || resp.StatusCode == 429:
			return nil, backend.Temporary(err)
		default:
			return nil, err
		}
	}
	if out.AccessToken == "" || out.ExpiresIn <= 0 || out.ExpiresIn > backend.MaxDownstreamExpiresIn {
		return nil, errors.New("upstream: response without access_token or with an invalid expires_in")
	}
	if out.TokenType != "" && !strings.EqualFold(out.TokenType, "bearer") {
		return nil, fmt.Errorf("upstream: unsupported token_type %q", out.TokenType)
	}
	t := &backend.Token{AccessToken: out.AccessToken, TokenType: "Bearer",
		ExpiresIn: time.Duration(out.ExpiresIn) * time.Second, LifetimeSetDownstream: b.cfg.AcceptDownstreamLifetime}
	if out.Scope != "" {
		t.Scopes = strings.Fields(out.Scope)
	}
	if capped {
		// Report what the upstream returned (or, when it says nothing,
		// exactly what was sent), and never a token with a scope that was
		// neither requested nor configured as an accepted extra.
		if t.Scopes == nil {
			t.Scopes = sent
		}
		for _, sc := range t.Scopes {
			if !slices.Contains(sent, sc) && !slices.Contains(b.cfg.ExtraScopesAllowed, sc) {
				return nil, fmt.Errorf("upstream: %s returned scope %q, which was neither requested nor in extra_scopes_allowed", hreq.URL.Host, sc)
			}
		}
	}
	return t, nil
}

func (b *Backend) request(ctx context.Context, form url.Values) (*http.Request, error) {
	switch b.cfg.ClientAuth {
	case AuthPost:
		form.Set("client_id", b.cfg.ClientID)
		form.Set("client_secret", b.secret)
	case AuthPrivateKeyJWT:
		now := b.now()
		ca, err := b.keys.Sign("JWT", map[string]any{
			"iss": b.cfg.ClientID, "sub": b.cfg.ClientID, "aud": b.cfg.TokenEndpoint,
			"iat": now.Unix(), "exp": now.Add(60 * time.Second).Unix(), "jti": randomID(),
		})
		if err != nil {
			return nil, err
		}
		form.Set("client_id", b.cfg.ClientID)
		form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
		form.Set("client_assertion", ca)
	case AuthNone:
		form.Set("client_id", b.cfg.ClientID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.cfg.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if b.cfg.ClientAuth == AuthBasic {
		// RFC 6749 section 2.3.1: form-encode id and secret before Basic.
		req.SetBasicAuth(url.QueryEscape(b.cfg.ClientID), url.QueryEscape(b.secret))
	}
	return req, nil
}

// ReservedAudiences implements backend.AudienceReserver.
func (b *Backend) ReservedAudiences() []string {
	return []string{b.cfg.Assertion.Audience, b.cfg.TokenEndpoint}
}

func randomID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// ExtraScopes returns extra_scopes_allowed (for configuration checks).
func (b *Backend) ExtraScopes() []string { return b.cfg.ExtraScopesAllowed }
