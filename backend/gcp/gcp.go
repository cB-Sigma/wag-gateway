// Package gcp is a backend for Google Cloud. A Workload Identity Federation
// pool has an OIDC provider that trusts the gateway's issuer. For an admitted
// agent the gateway signs a short JWT for that agent and exchanges it at
// Google's Security Token Service for a federated access token. It then
// either returns that token (principal:// and principalSet:// IAM bindings
// grant it access directly) or uses it to impersonate a service account with
// IAM Credentials generateAccessToken, which returns an access token whose
// lifetime is exactly the policy's token_ttl.
//
// The JWT:
//
//	iss  the gateway's issuer
//	sub  "<registration>:<agent sub>"   (map it to google.subject; at most 127 bytes there)
//	aud  https://iam.googleapis.com/<provider resource name>, or the configured audience
//
// plus the wag_* claims, which attribute mappings can use
// (assertion.wag_workspace, assertion.wag_agent_id, ...).
//
// No Google credential is stored: the STS call is unauthenticated and the
// impersonation call uses the federated token.
package gcp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/cB-Sigma/wag-gateway/backend"
	"github.com/cB-Sigma/wag-gateway/signing"
)

const (
	tokenExchange   = "urn:ietf:params:oauth:grant-type:token-exchange"
	tokenTypeJWT    = "urn:ietf:params:oauth:token-type:jwt"
	tokenTypeAccess = "urn:ietf:params:oauth:token-type:access_token"
	cloudPlatform   = "https://www.googleapis.com/auth/cloud-platform"
	// Lifetime of the JWT the gateway exchanges when it impersonates a
	// service account (the federated token is used once, immediately).
	exchangeJWTLifetime = 5 * time.Minute
	maxImpersonation    = 12 * time.Hour
)

// Config is the backend configuration.
type Config struct {
	// WorkloadIdentityProvider is the provider's resource name:
	// projects/<number>/locations/global/workloadIdentityPools/<pool>/providers/<provider>.
	WorkloadIdentityProvider string `yaml:"workload_identity_provider"`
	// Audience of the gateway's JWT. Default
	// https://iam.googleapis.com/<workload_identity_provider>, the provider's
	// default allowed audience.
	Audience string `yaml:"audience"`
	// ServiceAccount to impersonate by default; a policy may set
	// params.gcp_service_account. Without one, the federated token is returned.
	ServiceAccount string `yaml:"service_account"`
	// Scopes for the token. Default cloud-platform; params.gcp_scopes
	// (space-separated) overrides.
	Scopes []string `yaml:"scopes"`
	// AcceptDownstreamLifetime returns federated tokens whose lifetime
	// Google sets beyond the policy's token_ttl (logged; capped by
	// max_downstream_token_ttl). Without it they are refused.
	AcceptDownstreamLifetime bool `yaml:"accept_downstream_lifetime"`
	// Endpoint overrides (tests). Defaults: https://sts.googleapis.com/v1/token
	// and https://iamcredentials.googleapis.com.
	STSEndpoint            string `yaml:"sts_endpoint"`
	IAMCredentialsEndpoint string `yaml:"iam_credentials_endpoint"`
	// AllowHTTP permits http endpoint overrides (needs insecure_dev).
	AllowHTTP bool `yaml:"-"`
}

// Backend issues Google Cloud access tokens.
type Backend struct {
	name   string
	cfg    Config
	issuer string
	keys   *signing.Keyset
	http   *http.Client
	now    func() time.Time
}

var (
	providerName   = regexp.MustCompile(`^projects/[0-9]+/locations/global/workloadIdentityPools/[a-z0-9-]{4,32}/providers/[a-z0-9-]{4,32}$`)
	serviceAccount = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]@[a-z0-9.-]+\.iam\.gserviceaccount\.com$`)
	scopeURL       = regexp.MustCompile(`^https://www\.googleapis\.com/auth/[a-z0-9._/-]+$`)
)

// New validates the configuration.
func New(name string, cfg Config, issuer string, keys *signing.Keyset) (*Backend, error) {
	if keys == nil || issuer == "" {
		return nil, errors.New("gcp: needs the gateway's issuer and signing keys")
	}
	if _, alg := keys.Active(); alg != jose.ES256 {
		// Google Cloud accepts RSA and ECDSA signatures only (ES256 here), not EdDSA.
		return nil, fmt.Errorf("gcp: Google Cloud needs ES256 tokens; the gateway signs with %s (use an ES256 signing key)", alg)
	}
	if !providerName.MatchString(cfg.WorkloadIdentityProvider) {
		return nil, errors.New("gcp: workload_identity_provider must be projects/<number>/locations/global/workloadIdentityPools/<pool>/providers/<provider>")
	}
	if cfg.Audience == "" {
		cfg.Audience = "https://iam.googleapis.com/" + cfg.WorkloadIdentityProvider
	}
	if cfg.ServiceAccount != "" && !serviceAccount.MatchString(cfg.ServiceAccount) {
		return nil, fmt.Errorf("gcp: invalid service_account %q", cfg.ServiceAccount)
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{cloudPlatform}
	}
	for _, s := range cfg.Scopes {
		if !scopeURL.MatchString(s) {
			return nil, fmt.Errorf("gcp: invalid scope %q", s)
		}
	}
	if cfg.STSEndpoint == "" {
		cfg.STSEndpoint = "https://sts.googleapis.com/v1/token"
	}
	if cfg.IAMCredentialsEndpoint == "" {
		cfg.IAMCredentialsEndpoint = "https://iamcredentials.googleapis.com"
	}
	for _, e := range []string{cfg.STSEndpoint, cfg.IAMCredentialsEndpoint} {
		u, err := url.Parse(e)
		if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
			(u.Scheme != "https" && (u.Scheme != "http" || !cfg.AllowHTTP)) {
			return nil, fmt.Errorf("gcp: endpoint %q must be an https URL without query or credentials", e)
		}
	}
	cfg.IAMCredentialsEndpoint = strings.TrimSuffix(cfg.IAMCredentialsEndpoint, "/")
	return &Backend{
		name: name, cfg: cfg, issuer: issuer, keys: keys, now: time.Now,
		http: &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}, nil
}

// Name implements backend.Backend.
func (b *Backend) Name() string { return b.name }

// ReservedAudiences implements backend.AudienceReserver: a gateway access
// token for the provider's audience would be exchangeable at Google's STS.
func (b *Backend) ReservedAudiences() []string {
	return []string{b.cfg.Audience, "//iam.googleapis.com/" + b.cfg.WorkloadIdentityProvider}
}

// CheckPolicy implements backend.PolicyChecker.
func (b *Backend) CheckPolicy(_ string, ttl time.Duration, params map[string]string) error {
	for k := range params {
		if strings.HasPrefix(k, "gcp_") && k != "gcp_service_account" && k != "gcp_scopes" {
			return fmt.Errorf("gcp: unknown param %q", k)
		}
	}
	if sa, ok := params["gcp_service_account"]; ok && !serviceAccount.MatchString(sa) {
		return fmt.Errorf("gcp: invalid gcp_service_account %q", sa)
	}
	if s, ok := params["gcp_scopes"]; ok {
		if _, err := scopes(s); err != nil {
			return err
		}
	}
	if ttl > maxImpersonation {
		return errors.New("gcp: token_ttl above Google's 12h maximum")
	}
	return nil
}

func scopes(s string) ([]string, error) {
	f := strings.Fields(strings.ReplaceAll(s, ",", " "))
	if len(f) == 0 {
		return nil, errors.New("gcp: gcp_scopes is empty")
	}
	for _, x := range f {
		if !scopeURL.MatchString(x) {
			return nil, fmt.Errorf("gcp: invalid scope %q in gcp_scopes", x)
		}
	}
	return f, nil
}

// Issue implements backend.Backend.
func (b *Backend) Issue(ctx context.Context, req *backend.Request) (*backend.Token, error) {
	if err := b.CheckPolicy(req.Policy, req.TTL, req.Params); err != nil {
		return nil, err
	}
	sc := b.cfg.Scopes
	if s := req.Params["gcp_scopes"]; s != "" {
		sc, _ = scopes(s)
	}
	sa := b.cfg.ServiceAccount
	if s := req.Params["gcp_service_account"]; s != "" {
		sa = s
	}
	life := exchangeJWTLifetime
	if sa == "" {
		// The federated token is returned: keep the JWT within the policy TTL.
		life = min(req.TTL, time.Hour)
	}
	jwt, err := b.jwt(req, life)
	if err != nil {
		return nil, err
	}
	fed, fedLife, err := b.exchange(ctx, jwt, sc)
	if err != nil {
		return nil, err
	}
	if sa == "" {
		tok := &backend.Token{AccessToken: fed, TokenType: "Bearer", ExpiresIn: fedLife, Scopes: []string{},
			IssuedTokenType: tokenTypeAccess, Extra: map[string]any{"gcp_scopes": strings.Join(sc, " ")}}
		if fedLife > req.TTL+5*time.Second {
			if !b.cfg.AcceptDownstreamLifetime {
				return nil, fmt.Errorf("gcp: Google's federated token lives %s, beyond the policy's %s; impersonate a service account or set accept_downstream_lifetime", fedLife, req.TTL)
			}
			tok.LifetimeSetDownstream = true
		}
		return tok, nil
	}
	at, exp, err := b.impersonate(ctx, fed, sa, sc, req.TTL)
	if err != nil {
		return nil, err
	}
	// Google's OAuth scopes go in gcp_scopes; the response's scope member
	// stays for the policy's scopes, which Google does not know about.
	return &backend.Token{AccessToken: at, TokenType: "Bearer", ExpiresIn: exp, Scopes: []string{}, IssuedTokenType: tokenTypeAccess,
		Extra: map[string]any{"gcp_service_account": sa, "gcp_scopes": strings.Join(sc, " ")}}, nil
}

func (b *Backend) jwt(req *backend.Request, life time.Duration) (string, error) {
	now := b.now()
	c := backend.AgentClaims(req)
	c["iss"], c["sub"], c["aud"] = b.issuer, backend.AgentSubject(req), b.cfg.Audience
	c["iat"], c["nbf"], c["exp"], c["jti"] = now.Unix(), now.Unix(), now.Add(life).Unix(), randomID()
	return b.keys.Sign("JWT", c)
}

func (b *Backend) exchange(ctx context.Context, jwt string, sc []string) (string, time.Duration, error) {
	body, _ := json.Marshal(map[string]string{
		"grantType":          tokenExchange,
		"audience":           "//iam.googleapis.com/" + b.cfg.WorkloadIdentityProvider,
		"scope":              strings.Join(sc, " "),
		"requestedTokenType": tokenTypeAccess,
		"subjectToken":       jwt,
		"subjectTokenType":   tokenTypeJWT,
	})
	var out struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := b.post(ctx, b.cfg.STSEndpoint, "", body, &out); err != nil {
		return "", 0, err
	}
	if out.AccessToken == "" || out.ExpiresIn <= 0 || out.ExpiresIn > backend.MaxDownstreamExpiresIn ||
		(out.TokenType != "" && !strings.EqualFold(out.TokenType, "Bearer")) {
		return "", 0, errors.New("gcp: sts: response without a bearer access_token or with an invalid expires_in")
	}
	return out.AccessToken, time.Duration(out.ExpiresIn) * time.Second, nil
}

func (b *Backend) impersonate(ctx context.Context, fed, sa string, sc []string, ttl time.Duration) (string, time.Duration, error) {
	secs := int64(ttl / time.Second)
	body, _ := json.Marshal(map[string]any{"scope": sc, "lifetime": fmt.Sprintf("%ds", secs)})
	var out struct {
		AccessToken string    `json:"accessToken"`
		ExpireTime  time.Time `json:"expireTime"`
	}
	endpoint := b.cfg.IAMCredentialsEndpoint + "/v1/projects/-/serviceAccounts/" + url.PathEscape(sa) + ":generateAccessToken"
	if err := b.post(ctx, endpoint, fed, body, &out); err != nil {
		return "", 0, err
	}
	exp := out.ExpireTime.Sub(b.now())
	if out.AccessToken == "" || exp <= 0 || exp > ttl+time.Minute {
		return "", 0, fmt.Errorf("gcp: generateAccessToken returned no token or one expiring at %s, outside the requested %s",
			out.ExpireTime.Format(time.RFC3339), ttl)
	}
	return out.AccessToken, min(exp, ttl), nil
}

func (b *Backend) post(ctx context.Context, endpoint, bearer string, body []byte, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := b.http.Do(req)
	if err != nil {
		return backend.Temporary(fmt.Errorf("gcp: %s: %w", req.URL.Host, err))
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return backend.Temporary(fmt.Errorf("gcp: %s: %w", req.URL.Host, err))
	}
	if resp.StatusCode != http.StatusOK {
		// STS answers {"error": "...", "error_description": "..."}; IAM
		// Credentials answers {"error": {"code", "message", "status"}}.
		var e struct {
			Error       json.RawMessage `json:"error"`
			Description string          `json:"error_description"`
		}
		_ = json.Unmarshal(raw, &e)
		msg := e.Description
		var code string
		if json.Unmarshal(e.Error, &code) != nil {
			var g struct {
				Message string `json:"message"`
				Status  string `json:"status"`
			}
			_ = json.Unmarshal(e.Error, &g)
			code, msg = g.Status, g.Message
		}
		err := fmt.Errorf("gcp: %s: status %d %s: %s", req.URL.Host, resp.StatusCode, code, firstLine(msg))
		switch {
		case resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests:
			return backend.Temporary(err)
		case resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnauthorized ||
			resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotFound:
			return backend.Refused(err)
		default:
			return err
		}
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("gcp: %s: unreadable response: %w", req.URL.Host, err)
	}
	return nil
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
