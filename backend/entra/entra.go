// Package entra is a backend for Microsoft Entra ID. The gateway never
// forwards the Workload Authorization Grant; it authenticates to Entra with
// its own federated credential and asks for an app-only token for the
// resource.
//
// Two modes:
//
//   - "app" (B1): one Entra app registration (or managed identity) for the
//     gateway. Every agent the policy admits gets a token for the same app
//     identity; per-agent attribution exists only in the gateway's logs.
//   - "agent_id" (B2, experimental): Microsoft Entra Agent ID. Each WAG
//     agent is mapped by (registration, agent_id or sub) to an agent
//     identity. The gateway's agent identity blueprint exchanges its
//     credential for a token scoped to that agent identity (fmi_path), which
//     is then the client assertion for the agent identity's own
//     client_credentials request. Unmapped agents are refused.
//   - "on_behalf_of": for people signed in with Entra only (see obo.go). The
//     gateway exchanges the person's own Entra access token for a token for
//     one configured downstream scope (RFC 7523 jwt-bearer with
//     requested_token_use=on_behalf_of), authenticating with its own client
//     assertion. Never for agents.
//
// Scopes: Entra's app roles decide what a token can do. The token response
// reports the Entra scope requested ("<resource>/.default"), not the
// policy's scopes. In app mode every admitted agent receives the same cached
// token for a scope; it cannot be attributed or revoked per agent downstream.
//
// The gateway's own credential is a client assertion from one of:
//
//   - "self": a JWT signed by the gateway under its own issuer. Configure a
//     federated identity credential on the app with the gateway's issuer,
//     the configured subject, and audience api://AzureADTokenExchange.
//     Entra must be able to reach the gateway's discovery document.
//   - "managed_identity": an Azure managed identity token from IMDS for
//     api://AzureADTokenExchange, trusted by a federated credential.
//   - "file": a token file such as AKS workload identity's
//     AZURE_FEDERATED_TOKEN_FILE.
package entra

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
	"sync"
	"time"

	"github.com/cB-Sigma/wag-gateway/backend"
	"github.com/cB-Sigma/wag-gateway/signing"
)

// Modes and credential sources.
const (
	ModeApp     = "app"
	ModeAgentID = "agent_id"
	ModeOBO     = "on_behalf_of"

	CredSelf            = "self"
	CredManagedIdentity = "managed_identity"
	CredFile            = "file"

	exchangeAudience = "api://AzureADTokenExchange"
	assertionType    = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
)

// Config is the backend configuration.
type Config struct {
	// TenantID of the Entra tenant.
	TenantID string `yaml:"tenant_id"`
	// Authority defaults to https://login.microsoftonline.com.
	Authority string `yaml:"authority"`
	// ClientID of the app registration (app mode) or the agent identity
	// blueprint (agent_id mode).
	ClientID   string     `yaml:"client_id"`
	Mode       string     `yaml:"mode"`
	Credential Credential `yaml:"credential"`
	// Agents maps WAG agents to Entra agent identities (agent_id mode).
	Agents []AgentMapping `yaml:"agents"`
	// OBOCacheSize bounds the on-behalf-of token cache (on_behalf_of mode).
	// Default 10000; -1 disables the cache.
	OBOCacheSize int `yaml:"obo_cache_size"`
	// AppIDURIs are the gateway application's other identifier URIs (custom
	// application ID URIs), so that no policy's entra_scope names the
	// gateway itself (on_behalf_of mode). api://<client_id> is always
	// refused.
	AppIDURIs []string `yaml:"app_id_uris"`
}

// Credential configures the gateway's client assertion.
type Credential struct {
	Source string `yaml:"source"`
	// Subject of self-signed assertions. Default
	// "urn:wag-gateway:backend:<backend name>".
	Subject string `yaml:"subject"`
	// ManagedIdentityClientID selects a user-assigned identity.
	ManagedIdentityClientID string `yaml:"managed_identity_client_id"`
	// TokenFile for the file source. Default $AZURE_FEDERATED_TOKEN_FILE.
	TokenFile string `yaml:"token_file"`
	// IMDSEndpoint overrides the managed identity endpoint (tests).
	IMDSEndpoint string `yaml:"imds_endpoint"`
}

// AgentMapping maps one WAG agent to an Entra agent identity. Match by
// agent_id claim or by sub; both are scoped to the registration.
type AgentMapping struct {
	Registration    string `yaml:"registration"`
	AgentID         string `yaml:"agent_id"`
	Sub             string `yaml:"sub"`
	AgentIdentityID string `yaml:"agent_identity_id"`
}

// Backend issues Entra tokens.
type Backend struct {
	name   string
	cfg    Config
	http   *http.Client
	issuer string
	keys   *signing.Keyset
	now    func() time.Time

	mu    sync.Mutex
	cache map[string]cached // app mode tokens by scope

	obo *oboCache // on_behalf_of mode
}

type cached struct {
	token   string
	expires time.Time
}

// New validates the configuration.
func New(name string, cfg Config, issuer string, keys *signing.Keyset) (*Backend, error) {
	return NewWithOptions(name, cfg, Options{Issuer: issuer, Keys: keys})
}

// Options are what NewWithOptions needs beyond the configuration.
type Options struct {
	Issuer string
	Keys   *signing.Keyset
	// AllowLoopbackHTTP accepts an http authority on localhost, 127.0.0.1
	// or [::1] (insecure_dev; fake Entra servers in tests).
	AllowLoopbackHTTP bool
}

// NewWithOptions validates the configuration.
func NewWithOptions(name string, cfg Config, o Options) (*Backend, error) {
	issuer, keys := o.Issuer, o.Keys
	if cfg.TenantID == "" || cfg.ClientID == "" {
		return nil, errors.New("entra: tenant_id and client_id are required")
	}
	if !safeSegment(cfg.TenantID) {
		return nil, errors.New("entra: invalid tenant_id")
	}
	if cfg.Authority == "" {
		cfg.Authority = "https://login.microsoftonline.com"
	}
	if !authorityOK(cfg.Authority, o.AllowLoopbackHTTP) {
		return nil, errors.New("entra: authority must be an https URL without a path")
	}
	switch cfg.Mode {
	case "":
		cfg.Mode = ModeApp
	case ModeApp:
	case ModeOBO:
		if len(cfg.Agents) > 0 {
			return nil, errors.New("entra: agents are for agent_id mode")
		}
		if !guid(cfg.TenantID) || !guid(cfg.ClientID) {
			return nil, errors.New("entra: on_behalf_of mode needs tenant_id and client_id as lower-case GUIDs")
		}
	case ModeAgentID:
		if len(cfg.Agents) == 0 {
			return nil, errors.New("entra: agent_id mode needs an agents mapping table")
		}
		for i, a := range cfg.Agents {
			if a.Registration == "" || a.AgentIdentityID == "" || (a.AgentID == "") == (a.Sub == "") {
				return nil, fmt.Errorf("entra: agents[%d] needs registration, agent_identity_id and exactly one of agent_id or sub", i)
			}
		}
	default:
		return nil, fmt.Errorf("entra: mode must be app, agent_id or on_behalf_of (got %q)", cfg.Mode)
	}
	c := &cfg.Credential
	switch c.Source {
	case CredSelf:
		if keys == nil || issuer == "" {
			return nil, errors.New("entra: the self credential needs the gateway's issuer and keys")
		}
		if c.Subject == "" {
			// A namespace no agent subject can take, even with subject: original.
			c.Subject = "urn:wag-gateway:backend:" + name
		}
	case CredManagedIdentity:
		if c.IMDSEndpoint == "" {
			c.IMDSEndpoint = "http://169.254.169.254/metadata/identity/oauth2/token"
		}
	case CredFile:
		if c.TokenFile == "" {
			c.TokenFile = os.Getenv("AZURE_FEDERATED_TOKEN_FILE")
		}
		if c.TokenFile == "" {
			return nil, errors.New("entra: credential.token_file is required (or AZURE_FEDERATED_TOKEN_FILE)")
		}
	default:
		return nil, fmt.Errorf("entra: credential.source must be self, managed_identity or file (got %q)", c.Source)
	}
	if cfg.Mode != ModeOBO && (cfg.OBOCacheSize != 0 || len(cfg.AppIDURIs) > 0) {
		return nil, errors.New("entra: obo_cache_size and app_id_uris are for on_behalf_of mode")
	}
	for _, u := range cfg.AppIDURIs {
		if u == "" || strings.HasSuffix(u, "/") || strings.ContainsAny(u, " \t") {
			return nil, fmt.Errorf("entra: app_id_uris: %q is not an identifier URI (no trailing slash)", u)
		}
	}
	b := &Backend{
		name: name, cfg: cfg, issuer: issuer, keys: keys, now: time.Now, cache: map[string]cached{},
		http: &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}
	if cfg.Mode == ModeOBO {
		size := cfg.OBOCacheSize
		switch {
		case size == 0:
			size = 10_000
		case size < -1:
			return nil, errors.New("entra: obo_cache_size must be positive, or -1 to disable the cache")
		}
		b.obo = newOBOCache(size)
	}
	return b, nil
}

func authorityOK(a string, loopback bool) bool {
	u, err := url.Parse(a)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Trim(u.Path, "/") != "" {
		return false
	}
	h := u.Hostname()
	return u.Scheme == "https" || (loopback && u.Scheme == "http" && (h == "localhost" || h == "127.0.0.1" || h == "::1"))
}

func safeSegment(s string) bool {
	for _, r := range s {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '.'
		if !ok {
			return false
		}
	}
	return s != ""
}

// Name implements backend.Backend.
func (b *Backend) Name() string { return b.name }

// Issue implements backend.Backend. The Entra scope is params.entra_scope or
// "<resource>/.default".
func (b *Backend) Issue(ctx context.Context, req *backend.Request) (*backend.Token, error) {
	if b.cfg.Mode == ModeOBO {
		return b.issueOBO(ctx, req)
	}
	if req.Person != nil || req.SubjectToken != "" {
		return nil, errors.New("entra: this backend does not issue tokens for people")
	}
	scope := req.Params["entra_scope"]
	if scope == "" {
		scope = strings.TrimSuffix(req.Resource, "/") + "/.default"
	}
	if b.cfg.Mode == ModeAgentID {
		return b.issueAgentID(ctx, req, scope)
	}
	return b.issueApp(ctx, scope)
}

func (b *Backend) issueApp(ctx context.Context, scope string) (*backend.Token, error) {
	b.mu.Lock()
	if c, ok := b.cache[scope]; ok && b.now().Add(2*time.Minute).Before(c.expires) {
		b.mu.Unlock()
		return b.token(c, scope), nil
	}
	b.mu.Unlock()
	assertion, err := b.credential(ctx)
	if err != nil {
		return nil, err
	}
	tok, exp, err := b.clientCredentials(ctx, b.cfg.ClientID, scope, assertion, nil)
	if err != nil {
		return nil, err
	}
	c := cached{token: tok, expires: b.now().Add(exp)}
	b.mu.Lock()
	b.cache[scope] = c
	b.mu.Unlock()
	return b.token(c, scope), nil
}

// token reports the Entra scope actually requested: Entra's app roles, not
// the policy's scopes, decide what the token can do.
func (b *Backend) token(c cached, scope string) *backend.Token {
	return &backend.Token{AccessToken: c.token, TokenType: "Bearer", ExpiresIn: c.expires.Sub(b.now()),
		Scopes: []string{scope}, LifetimeSetDownstream: true}
}

// ReservedAudiences implements backend.AudienceReserver.
func (b *Backend) ReservedAudiences() []string { return []string{exchangeAudience} }

// LifetimeSetDownstream: Entra sets the lifetime of the tokens it issues.
func (b *Backend) LifetimeSetDownstream() bool { return true }

func (b *Backend) issueAgentID(ctx context.Context, req *backend.Request, scope string) (*backend.Token, error) {
	identity := ""
	for _, a := range b.cfg.Agents {
		if a.Registration != req.Registration {
			continue
		}
		if (a.AgentID != "" && a.AgentID == req.Grant.AgentID) || (a.Sub != "" && a.Sub == req.Agent.Subject) {
			identity = a.AgentIdentityID
			break
		}
	}
	if identity == "" {
		return nil, backend.Refused(errors.New("entra: no agent identity is mapped for this agent"))
	}
	blueprintAssertion, err := b.credential(ctx)
	if err != nil {
		return nil, err
	}
	// Step 1: the blueprint obtains an exchange token for the agent identity.
	fmi, _, err := b.clientCredentials(ctx, b.cfg.ClientID, exchangeAudience+"/.default", blueprintAssertion, url.Values{"fmi_path": {identity}})
	if err != nil {
		return nil, err
	}
	// Step 2: the agent identity uses it as its client assertion.
	tok, exp, err := b.clientCredentials(ctx, identity, scope, fmi, nil)
	if err != nil {
		return nil, err
	}
	return &backend.Token{AccessToken: tok, TokenType: "Bearer", ExpiresIn: exp, Scopes: []string{scope}, LifetimeSetDownstream: true}, nil
}

// credential returns the gateway's client assertion.
func (b *Backend) credential(ctx context.Context) (string, error) {
	c := b.cfg.Credential
	switch c.Source {
	case CredSelf:
		now := b.now()
		return b.keys.Sign("JWT", map[string]any{
			"iss": b.issuer, "sub": c.Subject, "aud": exchangeAudience,
			"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "jti": randomID(),
		})
	case CredFile:
		raw, err := os.ReadFile(c.TokenFile) //nolint:gosec // administrator-supplied path
		if err != nil {
			return "", backend.Temporary(fmt.Errorf("entra: read token file: %w", err))
		}
		return strings.TrimSpace(string(raw)), nil
	default:
		q := url.Values{"api-version": {"2018-02-01"}, "resource": {exchangeAudience}}
		if c.ManagedIdentityClientID != "" {
			q.Set("client_id", c.ManagedIdentityClientID)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.IMDSEndpoint+"?"+q.Encode(), nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("Metadata", "true")
		var out struct {
			AccessToken string `json:"access_token"`
		}
		if err := b.doJSON(req, &out); err != nil {
			return "", err
		}
		if out.AccessToken == "" {
			return "", backend.Temporary(errors.New("entra: managed identity returned no token"))
		}
		return out.AccessToken, nil
	}
}

func (b *Backend) tokenEndpoint() string {
	return strings.TrimSuffix(b.cfg.Authority, "/") + "/" + b.cfg.TenantID + "/oauth2/v2.0/token"
}

func (b *Backend) clientCredentials(ctx context.Context, clientID, scope, assertion string, extra url.Values) (string, time.Duration, error) {
	form := url.Values{
		"grant_type":            {"client_credentials"},
		"client_id":             {clientID},
		"scope":                 {scope},
		"client_assertion_type": {assertionType},
		"client_assertion":      {assertion},
	}
	for k, v := range extra {
		form[k] = v
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.tokenEndpoint(), strings.NewReader(form.Encode()))
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := b.doJSON(req, &out); err != nil {
		return "", 0, err
	}
	if out.AccessToken == "" || out.ExpiresIn <= 0 || out.ExpiresIn > backend.MaxDownstreamExpiresIn {
		return "", 0, errors.New("entra: token response without access_token or with an invalid expires_in")
	}
	return out.AccessToken, time.Duration(out.ExpiresIn) * time.Second, nil
}

func (b *Backend) doJSON(req *http.Request, out any) error {
	req.Header.Set("Accept", "application/json")
	resp, err := b.http.Do(req)
	if err != nil {
		return backend.Temporary(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return backend.Temporary(err)
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error       string `json:"error"`
			Description string `json:"error_description"`
		}
		_ = json.Unmarshal(body, &e)
		err := fmt.Errorf("entra: %s: status %d %s: %s", req.URL.Host, resp.StatusCode, e.Error, firstLine(e.Description))
		switch {
		case resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
			return backend.Refused(err)
		case resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests:
			return backend.Temporary(err)
		default:
			return err
		}
	}
	return json.Unmarshal(body, out)
}

func firstLine(s string) string {
	s, _, _ = strings.Cut(s, "\n")
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

func randomID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
