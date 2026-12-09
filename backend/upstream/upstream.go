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
// the client acting for the person, and idjag_* claims. A policy for people must set
// params.upstream_scope: the scope sent upstream is never the backend's
// default. client_credentials does not serve people (it cannot tell them
// apart).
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

	// ParamScope is the policy parameter that sets the scope sent upstream
	// for that policy (overriding config.scope and the granted scopes).
	// Policies for people must set it.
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
	return b, nil
}

// Name implements backend.Backend.
func (b *Backend) Name() string { return b.name }

// SupportsPeople implements backend.PeopleSupporter: only the jwt_bearer
// grant names the person upstream; client_credentials would give every
// person one shared identity.
func (b *Backend) SupportsPeople() bool { return b.cfg.Grant == GrantJWTBearer }

// PeopleParam names the policy parameter a policy for people must set, so a
// person's upstream scope is always chosen for people and never falls back
// to the agents' default (config.scope or the granted scopes).
func (b *Backend) PeopleParam() string { return ParamScope }

// CheckPolicy implements backend.PolicyChecker: upstream_scope, if set, must
// be a valid scope string.
func (b *Backend) CheckPolicy(_ string, _ time.Duration, params map[string]string) error {
	if v, ok := params[ParamScope]; ok {
		sc, err := wag.ParseScope(v)
		if err != nil || len(sc) == 0 {
			return fmt.Errorf("upstream: params.%s must be a non-empty scope string", ParamScope)
		}
	}
	return nil
}

// Issue implements backend.Backend.
func (b *Backend) Issue(ctx context.Context, req *backend.Request) (*backend.Token, error) {
	if (req.Person == nil) == (req.Grant == nil) {
		return nil, errors.New("upstream: a request names exactly one agent or person")
	}
	scope := b.cfg.Scope
	if scope == "" {
		scope = strings.Join(req.Scopes, " ")
	}
	if v := strings.Join(wag.SplitScope(req.Params[ParamScope]), " "); v != "" {
		scope = v
	}
	form := url.Values{}
	switch {
	case req.Person != nil:
		p := req.Person
		if !b.SupportsPeople() {
			return nil, errors.New("upstream: the client_credentials grant does not issue tokens for people")
		}
		if p.User == "" || p.IdentityProvider == "" || p.ClientID == "" {
			return nil, errors.New("upstream: person request without user, identity provider or client")
		}
		// Never the agents' default scope (configuration refuses such a
		// policy; this is the backstop).
		scope = strings.Join(wag.SplitScope(req.Params[ParamScope]), " ")
		if scope == "" {
			return nil, fmt.Errorf("upstream: policy %q for people does not set params.%s", req.Policy, ParamScope)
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
			"wag_iss": req.Agent.Issuer, "wag_sub": req.Agent.Subject, "wag_tenant": req.Agent.Tenant,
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
