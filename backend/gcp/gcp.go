// Package gcp is a backend for Google Cloud. A Workload Identity Federation
// pool has an OIDC provider that trusts the gateway's issuer. For an admitted
// agent the gateway signs a short JWT for that agent and exchanges it at
// Google's Security Token Service for a federated access token. It then
// either returns that token (principal:// and principalSet:// IAM bindings
// grant it access directly) or uses it to impersonate a service account with
// IAM Credentials generateAccessToken, which returns an access token whose
// lifetime is exactly the policy's token_ttl.
//
// Returning the federated token is an explicit choice
// (return_federated_token: true), and such a backend cannot impersonate:
// the federated token is a credential for the agent's federated principal
// everywhere that principal has access, including generateAccessToken on any
// service account it may impersonate, with the lifetime and scopes the agent
// picks. Bind federated principals by policy (principalSet with
// attribute.wag_policy) so each policy's grants stay separate.
//
// The JWT:
//
//	iss  the gateway's issuer
//	sub  "<registration>:<agent sub>"   (map it to google.subject; at most 127 bytes there)
//	aud  https://iam.googleapis.com/<provider resource name>, or the configured audience
//
// plus subject_type "agent" and the wag_* claims, which attribute mappings
// can use (assertion.wag_workspace, assertion.wag_agent_id, ...).
//
// For a person (an ID-JAG request) the JWT's sub is
// "person@<identity provider>:<user>", which no agent subject can equal
// (registration names cannot contain '@'), with subject_type "person",
// client_id and act.sub naming the client acting for the person, and idjag_*
// claims. A policy for people names its own service account
// (params.gcp_person_service_account) or, on a federated-token backend, opts
// in with params.gcp_person_federated_token: "true"; people never get the
// agents' default service account.
//
// No Google credential is stored: the STS call is unauthenticated and the
// impersonation call uses the federated token.
package gcp

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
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
	// maxGoogleSubject is google.subject's limit in bytes.
	maxGoogleSubject = 127

	// Policy params.
	paramServiceAccount       = "gcp_service_account"
	paramScopes               = "gcp_scopes"
	paramPersonServiceAccount = "gcp_person_service_account"
	paramPersonFederatedToken = "gcp_person_federated_token"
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
	// params.gcp_service_account. Without one (and without
	// return_federated_token) the policy is refused.
	ServiceAccount string `yaml:"service_account"`
	// ReturnFederatedToken returns Google's federated access token instead
	// of impersonating a service account. Its lifetime follows the gateway's
	// JWT, which is bounded by the policy's token_ttl.
	ReturnFederatedToken bool `yaml:"return_federated_token"`
	// AllowLifetimeExtension permits token_ttl above 1h for impersonation;
	// Google allows it only with the organization policy
	// constraints/iam.allowServiceAccountCredentialLifetimeExtension.
	AllowLifetimeExtension bool `yaml:"allow_lifetime_extension"`
	// Scopes for the token. Default cloud-platform; params.gcp_scopes
	// (space-separated) overrides.
	Scopes []string `yaml:"scopes"`
	// GoogleSubjectClaim names the JWT claim the provider maps to
	// google.subject: "sub" (default; at most 127 bytes, else the request is
	// refused) or "wag_subject_hash" (32 hex characters, a hash of the
	// subject, for agents whose subjects are longer).
	GoogleSubjectClaim string `yaml:"google_subject_claim"`
	// SharedWithAgents allows this backend's workload identity pool to serve
	// both policies for agents and policies for people. Without it the
	// configuration check refuses such a pool: give people their own pool.
	// Set it only with the shared-pool hardening (subject_type conditions,
	// conditional mappings, no principalSet://.../* bindings).
	SharedWithAgents bool `yaml:"shared_with_agents"`
	// Endpoint overrides (tests). Defaults: https://sts.googleapis.com/v1/token
	// and https://iamcredentials.googleapis.com.
	STSEndpoint            string `yaml:"sts_endpoint"`
	IAMCredentialsEndpoint string `yaml:"iam_credentials_endpoint"`
	// AllowHTTP permits http endpoint overrides and hosts other than
	// Google's (local fakes; set from insecure_dev, never from YAML).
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
	serviceAccount = regexp.MustCompile(`^([a-z][a-z0-9-]{4,28}[a-z0-9]@[a-z0-9.-]+\.iam|[0-9]+-compute@developer|[a-z0-9.-]+@appspot)\.gserviceaccount\.com$`)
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
	switch cfg.GoogleSubjectClaim {
	case "":
		cfg.GoogleSubjectClaim = "sub"
	case "sub", "wag_subject_hash":
	default:
		return nil, errors.New("gcp: google_subject_claim must be sub or wag_subject_hash")
	}
	if cfg.ReturnFederatedToken && len(cfg.Scopes) > 0 && (len(cfg.Scopes) != 1 || cfg.Scopes[0] != cloudPlatform) {
		return nil, errors.New("gcp: a federated token is cloud-platform; scopes cannot narrow it (impersonate a service account instead)")
	}
	if cfg.ReturnFederatedToken && cfg.ServiceAccount != "" {
		return nil, errors.New("gcp: return_federated_token and service_account exclude each other; use two backends")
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
		if h := strings.ToLower(u.Hostname()); !cfg.AllowHTTP && h != "sts.googleapis.com" && h != "iamcredentials.googleapis.com" &&
			!strings.HasSuffix(h, ".p.googleapis.com") {
			// Every JWT sent there is exchangeable at Google's STS.
			return nil, fmt.Errorf("gcp: endpoint host %q is not a Google API (other hosts need insecure_dev)", h)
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
	r := []string{"https://iam.googleapis.com/" + b.cfg.WorkloadIdentityProvider, "//iam.googleapis.com/" + b.cfg.WorkloadIdentityProvider}
	if b.cfg.Audience != r[0] {
		r = append(r, b.cfg.Audience)
	}
	return r
}

// SupportsPeople implements backend.PeopleSupporter: a person's subject
// token says subject_type "person" and names the client acting for them.
func (b *Backend) SupportsPeople() bool { return true }

// PeopleParam names the policy parameter a policy for people must set, so
// it never falls back to the agents' default service account:
// gcp_person_service_account, or gcp_person_federated_token on a backend
// that returns federated tokens.
func (b *Backend) PeopleParam() string {
	if b.cfg.ReturnFederatedToken {
		return paramPersonFederatedToken
	}
	return paramPersonServiceAccount
}

// PeopleOnlyParams lists the params only a policy for people may set.
func (b *Backend) PeopleOnlyParams() []string {
	return []string{paramPersonServiceAccount, paramPersonFederatedToken}
}

// CheckPolicy implements backend.PolicyChecker.
func (b *Backend) CheckPolicy(_ string, ttl time.Duration, params map[string]string) error {
	for k := range params {
		switch k {
		case paramServiceAccount, paramScopes, paramPersonServiceAccount, paramPersonFederatedToken:
		default:
			return fmt.Errorf("gcp: unknown param %q (known: %s, %s, %s, %s)", k,
				paramServiceAccount, paramScopes, paramPersonServiceAccount, paramPersonFederatedToken)
		}
	}
	sa, set := params[paramServiceAccount]
	psa, pset := params[paramPersonServiceAccount]
	pfed, pfedSet := params[paramPersonFederatedToken]
	switch {
	case set && pset:
		return errors.New("gcp: gcp_service_account and gcp_person_service_account exclude each other; a policy for people sets only gcp_person_service_account")
	case pset && b.cfg.ReturnFederatedToken:
		return errors.New("gcp: gcp_person_service_account on a backend with return_federated_token; set gcp_person_federated_token: \"true\" or use an impersonating backend")
	case pfedSet && !b.cfg.ReturnFederatedToken:
		return errors.New("gcp: gcp_person_federated_token on a backend without return_federated_token; set gcp_person_service_account")
	case pfedSet && pfed != "true":
		return errors.New(`gcp: gcp_person_federated_token must be "true"`)
	case pset && !serviceAccount.MatchString(psa):
		return fmt.Errorf("gcp: invalid gcp_person_service_account %q", psa)
	case set && b.cfg.ReturnFederatedToken:
		return errors.New("gcp: gcp_service_account on a backend with return_federated_token; use a separate backend")
	case b.cfg.ReturnFederatedToken && params[paramScopes] != "":
		// Nothing confirms Google narrows a federated token to them; don't pretend.
		return errors.New("gcp: gcp_scopes cannot narrow a federated token; impersonate a service account for narrower scopes")
	case set && !serviceAccount.MatchString(sa):
		return fmt.Errorf("gcp: invalid gcp_service_account %q", sa)
	case !set && !pset && b.cfg.ServiceAccount == "" && !b.cfg.ReturnFederatedToken:
		return errors.New("gcp: no service account: set service_account, params.gcp_service_account, or return_federated_token: true")
	}
	if s, ok := params["gcp_scopes"]; ok {
		if _, err := scopes(s); err != nil {
			return err
		}
	}
	switch {
	case b.cfg.ReturnFederatedToken && ttl > time.Hour:
		return errors.New("gcp: token_ttl above 1h; Google's federated tokens follow the gateway's JWT, which lives at most 1h")
	case !b.cfg.ReturnFederatedToken && ttl > time.Hour && !b.cfg.AllowLifetimeExtension:
		return errors.New("gcp: token_ttl above 1h needs allow_lifetime_extension (and Google's organization policy for it)")
	case ttl > maxImpersonation:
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
	if (req.Person == nil) == (req.Grant == nil) {
		return nil, errors.New("gcp: a request names exactly one agent or person")
	}
	if err := b.CheckPolicy(req.Policy, req.TTL, req.Params); err != nil {
		return nil, err
	}
	sc := b.cfg.Scopes
	if s := req.Params[paramScopes]; s != "" {
		sc, _ = scopes(s)
	}
	var sa, sub string
	if p := req.Person; p != nil {
		// Never the agents' default: the policy names the person's service
		// account, or opts in to the federated token, explicitly.
		switch {
		case p.User == "" || p.ClientID == "" || p.IdentityProvider == "":
			return nil, errors.New("gcp: person request without user, client or identity provider")
		case b.cfg.ReturnFederatedToken && req.Params[paramPersonFederatedToken] != "true":
			return nil, errors.New("gcp: a policy for people needs params.gcp_person_federated_token: \"true\" on this backend")
		case !b.cfg.ReturnFederatedToken && req.Params[paramPersonServiceAccount] == "":
			return nil, errors.New("gcp: a policy for people needs params.gcp_person_service_account; the agents' default service account is never used for people")
		}
		sa, sub = req.Params[paramPersonServiceAccount], PersonSubject(p)
	} else {
		for _, k := range b.PeopleOnlyParams() {
			if _, ok := req.Params[k]; ok {
				return nil, fmt.Errorf("gcp: %s is for policies for people only", k)
			}
		}
		var err error
		if sub, err = backend.AgentSubject(req); err != nil {
			return nil, err
		}
		sa = b.cfg.ServiceAccount
		if s := req.Params[paramServiceAccount]; s != "" {
			sa = s
		}
	}
	if err := b.checkSubject(sub); err != nil {
		return nil, fmt.Errorf("gcp: the subject %s: %w", kind(req), err)
	}
	// For the audit log: the federated principal (google.subject as the
	// provider maps it) and the service account it impersonates.
	principal := "principal://iam.googleapis.com/" + b.Pool() + "/subject/" + b.googleSubject(sub)
	life := exchangeJWTLifetime
	if b.cfg.ReturnFederatedToken {
		// Google gives the federated token the expiry of the JWT: keep it
		// within the policy TTL.
		life = min(req.TTL, time.Hour)
	}
	jwt, err := b.jwt(req, sub, life)
	if err != nil {
		return nil, err
	}
	// generateAccessToken needs a caller token with the cloud-platform
	// scope; the requested scopes go to the service account's token.
	exchangeScopes := []string{cloudPlatform}
	if b.cfg.ReturnFederatedToken {
		exchangeScopes = sc
	}
	fed, fedLife, err := b.exchange(ctx, jwt, exchangeScopes)
	if err != nil {
		return nil, err
	}
	if b.cfg.ReturnFederatedToken {
		if fedLife > life+5*time.Second {
			return nil, fmt.Errorf("gcp: Google's federated token lives %s, beyond the %s requested", fedLife, life)
		}
		return &backend.Token{AccessToken: fed, TokenType: "Bearer", ExpiresIn: min(fedLife, life),
			IssuedTokenType: tokenTypeAccess, Principal: principal, Extra: map[string]any{"gcp_scopes": strings.Join(sc, " ")}}, nil
	}
	at, exp, err := b.impersonate(ctx, fed, sa, sc, req.TTL)
	if err != nil {
		return nil, err
	}
	// Google's OAuth scopes go in gcp_scopes; the response's scope member
	// stays for the policy's scopes, which Google does not know about.
	return &backend.Token{AccessToken: at, TokenType: "Bearer", ExpiresIn: exp, IssuedTokenType: tokenTypeAccess,
		Principal: "serviceAccount:" + sa + " via " + principal, Extra: map[string]any{"gcp_service_account": sa, "gcp_scopes": strings.Join(sc, " ")}}, nil
}

// PersonSubject is the subject of a person's JWT:
// "person@<identity provider>:<user>". An agent's subject is
// "<registration>:<agent sub>" and registration names cannot contain '@', so
// the two never collide; identity provider and user names contain neither
// '@' nor ':', so two people never collide either.
func PersonSubject(p *backend.Person) string {
	return "person@" + p.IdentityProvider + ":" + p.User
}

// checkSubject refuses a subject google.subject cannot hold (when the
// provider maps it from sub): never truncate, two subjects could merge.
func (b *Backend) checkSubject(sub string) error {
	if b.cfg.GoogleSubjectClaim == "sub" && len(sub) > maxGoogleSubject {
		return fmt.Errorf("%q is %d bytes, beyond google.subject's %d; set google_subject_claim: wag_subject_hash", sub, len(sub), maxGoogleSubject)
	}
	return nil
}

// CheckPersonSubject reports whether the person subject of user at identity
// provider idp fits google.subject (a configuration-time check).
func (b *Backend) CheckPersonSubject(idp, user string) error {
	return b.checkSubject(PersonSubject(&backend.Person{IdentityProvider: idp, User: user}))
}

// googleSubject is the value the provider maps to google.subject.
func (b *Backend) googleSubject(sub string) string {
	if b.cfg.GoogleSubjectClaim == "wag_subject_hash" {
		return subjectHash(sub)
	}
	return sub
}

func subjectHash(sub string) string {
	h := sha256.Sum256([]byte(sub))
	return hex.EncodeToString(h[:16])
}

func kind(req *backend.Request) string {
	if req.Person != nil {
		return "of person " + req.Person.User
	}
	return "of the agent"
}

func (b *Backend) jwt(req *backend.Request, sub string, life time.Duration) (string, error) {
	now := b.now()
	var c map[string]any
	if p := req.Person; p != nil {
		// No wag_* claims: mappings and conditions written for agents
		// (assertion.wag_registration, assertion.wag_policy) do not match.
		c = map[string]any{
			"subject_type": "person", "client_id": p.ClientID, "act": map[string]string{"sub": p.ClientID},
			"idjag_identity_provider": p.IdentityProvider, "idjag_iss": p.Issuer, "idjag_sub": p.Subject,
			"idjag_user": p.User, "idjag_policy": req.Policy, "idjag_resource": req.Resource,
		}
		if p.Tenant != "" {
			c["idjag_tenant"] = p.Tenant
		}
		if p.EmailLink != "" {
			c["idjag_email_link"] = p.EmailLink
		}
	} else {
		var err error
		if c, err = backend.AgentClaims(req); err != nil {
			return "", err
		}
		c["subject_type"] = "agent"
	}
	c["iss"], c["sub"], c["aud"] = b.issuer, sub, b.cfg.Audience
	c["iat"], c["nbf"], c["exp"], c["jti"] = now.Unix(), now.Unix(), now.Add(life).Unix(), randomID()
	c["wag_subject_hash"] = subjectHash(sub)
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
	if err := b.post(ctx, b.cfg.STSEndpoint, "", body, &out, true); err != nil {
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
	if err := b.post(ctx, endpoint, fed, body, &out, false); err != nil {
		return "", 0, err
	}
	exp := out.ExpireTime.Sub(b.now())
	if out.AccessToken == "" || exp <= 0 || exp > ttl+time.Minute {
		return "", 0, fmt.Errorf("gcp: generateAccessToken returned no token or one expiring at %s, outside the requested %s",
			out.ExpireTime.Format(time.RFC3339), ttl)
	}
	return out.AccessToken, min(exp, ttl), nil
}

// post calls a Google API. sts selects the error mapping: Google's STS
// refuses agents with 400/401/403 (attribute conditions, audiences); IAM
// Credentials answers 403 when the principal may not impersonate and 400/404
// for configuration problems (lifetime, unknown service account).
func (b *Backend) post(ctx context.Context, endpoint, bearer string, body []byte, out any, sts bool) error {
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
		if len(e.Error) > 0 && json.Unmarshal(e.Error, &code) != nil {
			var g struct {
				Message string `json:"message"`
				Status  string `json:"status"`
			}
			if json.Unmarshal(e.Error, &g) == nil {
				code, msg = g.Status, g.Message
			}
		}
		err := fmt.Errorf("gcp: %s: status %d %s: %s", req.URL.Host, resp.StatusCode, code, firstLine(msg))
		switch {
		case resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests:
			return backend.Temporary(err)
		case sts && (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden ||
			code == "invalid_grant" || code == "unauthorized_client" || code == "access_denied"):
			// The provider's attribute condition or audience refused this agent.
			return backend.Refused(err)
		case !sts && resp.StatusCode == http.StatusForbidden:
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

// Pool is the workload identity pool of the backend's provider.
func (b *Backend) Pool() string {
	p, _, _ := strings.Cut(b.cfg.WorkloadIdentityProvider, "/providers/")
	return p
}

// SharesPoolWithAgents reports whether shared_with_agents is set.
func (b *Backend) SharesPoolWithAgents() bool { return b.cfg.SharedWithAgents }

// AgentServiceAccount is the service account a policy for agents with
// params impersonates ("" for a federated-token backend).
func (b *Backend) AgentServiceAccount(params map[string]string) string {
	if b.cfg.ReturnFederatedToken {
		return ""
	}
	if sa := params[paramServiceAccount]; sa != "" {
		return sa
	}
	return b.cfg.ServiceAccount
}

// PersonServiceAccount is the service account a policy for people with
// params impersonates ("" for none).
func (b *Backend) PersonServiceAccount(params map[string]string) string {
	return params[paramPersonServiceAccount]
}

// DefaultServiceAccount is the configured service_account ("" for none).
func (b *Backend) DefaultServiceAccount() string { return b.cfg.ServiceAccount }

// ReturnsFederatedToken reports whether the backend hands out Google's
// federated token instead of impersonating.
func (b *Backend) ReturnsFederatedToken() bool { return b.cfg.ReturnFederatedToken }
