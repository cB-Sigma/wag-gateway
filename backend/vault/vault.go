package vault

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/cB-Sigma/wag-gateway/backend"
	"github.com/cB-Sigma/wag-gateway/signing"
)

// Modes.
const (
	ModeToken = "token"
	ModeSSH   = "ssh"
)

// Auth methods.
const (
	AuthJWT        = "jwt"
	AuthAppRole    = "approle"
	AuthKubernetes = "kubernetes"
)

// Config is the backend configuration (YAML under backends[].config).
type Config struct {
	Address   string `yaml:"address"`
	Namespace string `yaml:"namespace"`
	CAFile    string `yaml:"ca_file"`
	// Mode is "token" (default) or "ssh".
	Mode  string      `yaml:"mode"`
	Auth  AuthConfig  `yaml:"auth"`
	Token TokenConfig `yaml:"token"`
	SSH   SSHConfig   `yaml:"ssh"`
}

// AuthConfig selects how the gateway authenticates to Vault.
type AuthConfig struct {
	Method string `yaml:"method"`
	Mount  string `yaml:"mount"`
	// Role is the Vault auth role (jwt, kubernetes, or ignored for approle).
	// Policies may override it per rule with params.vault_role (jwt only).
	Role string `yaml:"role"`
	// Audience of per-agent login JWTs (jwt method). Must match the role's
	// bound_audiences. Default "vault". Never a resource URL.
	Audience string `yaml:"audience"`
	// GatewayAudience is the audience of the gateway's own login JWT (ssh
	// mode, jwt method). Default "vault-gateway", distinct from Audience so
	// an agent role never accepts the gateway's login and vice versa.
	GatewayAudience string `yaml:"gateway_audience"`
	// AppRole credentials, from files.
	RoleIDFile   string `yaml:"role_id_file"`
	SecretIDFile string `yaml:"secret_id_file"`
	// Kubernetes service account token file.
	TokenFile string `yaml:"token_file"`
}

// TokenConfig applies to approle/kubernetes in token mode: the gateway
// creates child tokens through auth/token/create/<role>.
type TokenConfig struct {
	// Role is the token role. Required for approle/kubernetes token mode;
	// its allowed_policies bound what the gateway can hand out.
	Role string `yaml:"role"`
	// Policies are the default Vault policies of created tokens; a rule may
	// override with params.vault_policies (comma separated).
	Policies []string `yaml:"policies"`
}

// SSHConfig applies to ssh mode.
type SSHConfig struct {
	Mount string `yaml:"mount"`
	Role  string `yaml:"role"`
	// MaxTTL caps certificate lifetimes. Default 10m.
	MaxTTL time.Duration `yaml:"max_ttl"`
}

// Backend issues Vault tokens or SSH certificates.
type Backend struct {
	name   string
	cfg    Config
	c      *client
	issuer string
	keys   *signing.Keyset
	self   *selfToken
	now    func() time.Time
	log    func(msg string, args ...any)
}

// ReservedAudiences implements backend.AudienceReserver.
func (b *Backend) ReservedAudiences() []string {
	if b.cfg.Auth.Method != AuthJWT {
		return nil
	}
	return []string{b.cfg.Auth.Audience, b.cfg.Auth.GatewayAudience}
}

// SetLogger sets a logger for events that do not fail the request.
func (b *Backend) SetLogger(f func(msg string, args ...any)) { b.log = f }

// New validates cfg and returns a Backend. issuer and keys are the
// gateway's own (used to sign login JWTs for the jwt method).
func New(name string, cfg Config, issuer string, keys *signing.Keyset, insecureHTTP bool) (*Backend, error) {
	c, err := newClient(cfg.Address, cfg.Namespace, cfg.CAFile, insecureHTTP)
	if err != nil {
		return nil, err
	}
	if cfg.Mode == "" {
		cfg.Mode = ModeToken
	}
	a := &cfg.Auth
	switch a.Method {
	case AuthJWT:
		if a.Mount == "" {
			a.Mount = "jwt"
		}
		if a.Audience == "" {
			a.Audience = "vault"
		}
		if a.GatewayAudience == "" {
			a.GatewayAudience = "vault-gateway"
		}
		if a.GatewayAudience == a.Audience {
			return nil, errors.New("vault: auth.gateway_audience must differ from auth.audience")
		}
		if strings.Contains(a.Audience, ":") || strings.Contains(a.GatewayAudience, ":") {
			return nil, errors.New("vault: login audiences must be plain names without ':', so no policy resource (always an absolute URI) can equal them")
		}
		if a.Role == "" {
			return nil, errors.New("vault: auth.role is required for the jwt method")
		}
		if keys == nil {
			return nil, errors.New("vault: the jwt method needs the gateway's signing keys")
		}
	case AuthAppRole:
		if a.Mount == "" {
			a.Mount = "approle"
		}
		if a.RoleIDFile == "" || a.SecretIDFile == "" {
			return nil, errors.New("vault: approle needs role_id_file and secret_id_file")
		}
	case AuthKubernetes:
		if a.Mount == "" {
			a.Mount = "kubernetes"
		}
		if a.TokenFile == "" {
			a.TokenFile = "/var/run/secrets/kubernetes.io/serviceaccount/token"
		}
		if a.Role == "" {
			return nil, errors.New("vault: auth.role is required for the kubernetes method")
		}
	default:
		return nil, fmt.Errorf("vault: auth.method must be jwt, approle or kubernetes (got %q)", a.Method)
	}
	switch cfg.Mode {
	case ModeToken:
		if a.Method != AuthJWT && cfg.Token.Role == "" {
			return nil, errors.New("vault: token.role is required when the gateway creates tokens (approle/kubernetes)")
		}
	case ModeSSH:
		if cfg.SSH.Mount == "" {
			cfg.SSH.Mount = "ssh"
		}
		if cfg.SSH.Role == "" {
			return nil, errors.New("vault: ssh.role is required in ssh mode")
		}
		if cfg.SSH.MaxTTL <= 0 {
			cfg.SSH.MaxTTL = 10 * time.Minute
		}
	default:
		return nil, fmt.Errorf("vault: mode must be token or ssh (got %q)", cfg.Mode)
	}
	for _, m := range []string{a.Mount, cfg.SSH.Mount, cfg.Token.Role, cfg.SSH.Role, a.Role} {
		if !safePath(m) {
			return nil, fmt.Errorf("vault: %q is not a valid mount or role name", m)
		}
	}
	b := &Backend{name: name, cfg: cfg, c: c, issuer: issuer, keys: keys, now: time.Now}
	b.self = &selfToken{login: b.loginSelf, now: func() time.Time { return b.now() }}
	return b, nil
}

// safePath allows Vault mount/role names: letters, digits, - _ . and /
// (no "..", no leading /).
func safePath(s string) bool {
	if strings.Contains(s, "..") || strings.HasPrefix(s, "/") {
		return false
	}
	for _, r := range s {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' || r == '/'
		if !ok {
			return false
		}
	}
	return true
}

// Name implements backend.Backend.
func (b *Backend) Name() string { return b.name }

// SupportsPeople implements backend.PeopleSupporter: in token mode a
// person's Vault token records the user and the client acting for them
// (login JWT claims or token metadata, subject_type "person").
func (b *Backend) SupportsPeople() bool { return b.cfg.Mode == ModeToken }

// PeopleParam names the policy parameter a policy for people must set on
// this backend, so it never falls back to the agents' default role or
// policies: vault_role (JWT login) or vault_policies (child tokens).
func (b *Backend) PeopleParam() string {
	if b.cfg.Auth.Method == AuthJWT {
		return "vault_role"
	}
	return "vault_policies"
}

// Mode returns the configured mode.
func (b *Backend) Mode() string { return b.cfg.Mode }

// Issue implements backend.Backend (token mode).
func (b *Backend) Issue(ctx context.Context, req *backend.Request) (*backend.Token, error) {
	if b.cfg.Mode != ModeToken {
		return nil, errors.New("vault: backend is in ssh mode; use it from /ssh/sign")
	}
	if (req.Person == nil) == (req.Grant == nil) {
		return nil, errors.New("vault: a request names exactly one agent or person")
	}
	if b.cfg.Auth.Method == AuthJWT {
		return b.issueJWTLogin(ctx, req)
	}
	return b.issueChildToken(ctx, req)
}

// loginJWT signs a short login JWT for subject with extra claims.
func (b *Backend) loginJWT(sub string, extra map[string]any) (string, error) {
	extra["wag_gateway"] = false
	return b.loginJWTAud(sub, b.cfg.Auth.Audience, extra)
}

func (b *Backend) loginJWTAud(sub, aud string, extra map[string]any) (string, error) {
	now := b.now()
	c := map[string]any{
		"iss": b.issuer, "sub": sub, "aud": aud,
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(60 * time.Second).Unix(), "jti": randomID(),
	}
	for k, v := range extra {
		c[k] = v
	}
	return b.keys.Sign("JWT", c)
}

func (b *Backend) issueJWTLogin(ctx context.Context, req *backend.Request) (*backend.Token, error) {
	role := b.cfg.Auth.Role
	if r := req.Params["vault_role"]; r != "" {
		if !safePath(r) {
			return nil, fmt.Errorf("vault: invalid vault_role %q", r)
		}
		role = r
	}
	var jwt string
	var err error
	if p := req.Person; p != nil {
		// sub is the local user name (never contains ':', so it cannot be
		// an agent's "<registration>:<sub>"); the client is recorded.
		// No wag_gateway claim: agent roles bind wag_gateway=false, and a
		// person's login must not match them.
		jwt, err = b.loginJWTAud(p.User, b.cfg.Auth.Audience, map[string]any{
			"subject_type": "person", "act": map[string]string{"sub": p.ClientID}, "client_id": p.ClientID,
			"idjag_identity_provider": p.IdentityProvider, "idjag_iss": p.Issuer, "idjag_sub": p.Subject,
			"idjag_tenant": p.Tenant, "idjag_user": p.User, "idjag_policy": req.Policy, "idjag_resource": req.Resource,
			"scope": strings.Join(req.Scopes, " "),
		})
	} else {
		g := req.Grant
		jwt, err = b.loginJWT(req.Registration+":"+req.Agent.Subject, map[string]any{
			"subject_type": "agent",
			"wag_iss":      req.Agent.Issuer, "wag_sub": req.Agent.Subject, "wag_tenant": req.Agent.Tenant,
			"wag_workspace": g.Workspace, "wag_agent_id": g.AgentID, "wag_aud_tenant": g.AudTenant,
			"wag_registration": req.Registration, "wag_policy": req.Policy, "wag_resource": req.Resource,
			"scope": strings.Join(req.Scopes, " "),
		})
	}
	if err != nil {
		return nil, err
	}
	s, err := b.c.post(ctx, "auth/"+b.cfg.Auth.Mount+"/login", "", map[string]any{"role": role, "jwt": jwt})
	if err != nil {
		return nil, err
	}
	if s.Auth == nil || s.Auth.ClientToken == "" {
		return nil, errors.New("vault: login returned no token")
	}
	// The Vault role decides the TTL. Fail closed if the token could live
	// longer than the policy, now or by renewal: revoke it and refuse.
	if err := b.checkLifetime(ctx, s.Auth.ClientToken, req.TTL); err != nil {
		return nil, fmt.Errorf("vault: role %q: %w; set the role's token_ttl and token_explicit_max_ttl (or token_type=batch) to at most the policy's token_ttl", role, err)
	}
	lease := time.Duration(s.Auth.LeaseDuration) * time.Second
	return &backend.Token{AccessToken: s.Auth.ClientToken, TokenType: "Bearer", ExpiresIn: lease, Scopes: req.Scopes}, nil
}

func (b *Backend) issueChildToken(ctx context.Context, req *backend.Request) (*backend.Token, error) {
	policies := b.cfg.Token.Policies
	if p := req.Params["vault_policies"]; p != "" {
		policies = nil
		for _, x := range strings.Split(p, ",") {
			if x = strings.TrimSpace(x); x != "" {
				policies = append(policies, x)
			}
		}
	}
	if len(policies) == 0 {
		return nil, errors.New("vault: no Vault policies configured for this rule (token.policies or params.vault_policies)")
	}
	body := map[string]any{
		"policies":         policies,
		"ttl":              seconds(req.TTL),
		"explicit_max_ttl": seconds(req.TTL),
		"renewable":        false,
	}
	if p := req.Person; p != nil {
		body["display_name"] = "idjag-" + p.User
		body["meta"] = map[string]string{
			"subject_type": "person", "idjag_user": p.User, "idjag_client": p.ClientID,
			"idjag_identity_provider": p.IdentityProvider, "idjag_iss": p.Issuer, "idjag_sub": p.Subject,
			"idjag_tenant": p.Tenant, "idjag_policy": req.Policy, "idjag_resource": req.Resource,
		}
	} else {
		g := req.Grant
		body["display_name"] = "wag-" + req.Registration
		body["meta"] = map[string]string{
			"subject_type": "agent",
			"wag_iss":      req.Agent.Issuer, "wag_sub": req.Agent.Subject, "wag_tenant": req.Agent.Tenant,
			"wag_workspace": g.Workspace, "wag_agent_id": g.AgentID, "wag_registration": req.Registration,
			"wag_policy": req.Policy, "wag_resource": req.Resource,
		}
	}
	s, err := b.withSelf(ctx, func(tok string) (*secret, error) {
		return b.c.post(ctx, "auth/token/create/"+b.cfg.Token.Role, tok, body)
	})
	if err != nil {
		return nil, err
	}
	if s.Auth == nil || s.Auth.ClientToken == "" {
		return nil, errors.New("vault: token create returned no token")
	}
	if s.Auth.Renewable {
		b.revoke(ctx, s.Auth.ClientToken)
		return nil, errors.New("vault: created token is renewable; the token role must not allow renewal")
	}
	if err := b.checkLifetime(ctx, s.Auth.ClientToken, req.TTL); err != nil {
		return nil, fmt.Errorf("vault: created token: %w", err)
	}
	lease := time.Duration(s.Auth.LeaseDuration) * time.Second
	return &backend.Token{AccessToken: s.Auth.ClientToken, TokenType: "Bearer", ExpiresIn: lease, Scopes: req.Scopes}, nil
}

// ttlSlack tolerates Vault rounding lifetimes to whole seconds.
const ttlSlack = 5 * time.Second

// checkLifetime looks the token up and refuses it (revoking it) unless it
// expires, cannot be renewed past the policy TTL, and is not periodic.
func (b *Backend) checkLifetime(ctx context.Context, token string, limit time.Duration) error {
	s, err := b.c.get(ctx, "auth/token/lookup-self", token)
	if err != nil {
		b.revoke(ctx, token)
		return fmt.Errorf("lookup-self: %w", err)
	}
	num := func(k string) time.Duration {
		switch v := s.Data[k].(type) {
		case float64:
			return time.Duration(v) * time.Second
		case json.Number:
			n, _ := v.Int64()
			return time.Duration(n) * time.Second
		}
		return 0
	}
	ttl, explicitMax, period := num("ttl"), num("explicit_max_ttl"), num("period")
	renewable, _ := s.Data["renewable"].(bool)
	var reason string
	switch {
	case ttl <= 0:
		reason = "the token never expires"
	case ttl > limit+ttlSlack:
		reason = fmt.Sprintf("the token lives %s, longer than the policy's %s", ttl, limit)
	case period > 0:
		reason = "the token is periodic and can be renewed indefinitely"
	case renewable && (explicitMax <= 0 || explicitMax > limit+ttlSlack):
		reason = fmt.Sprintf("the token is renewable without an explicit max TTL of at most %s", limit)
	}
	if reason != "" {
		b.revoke(ctx, token)
		return errors.New(reason)
	}
	return nil
}

func (b *Backend) revoke(ctx context.Context, token string) {
	if _, err := b.c.post(context.WithoutCancel(ctx), "auth/token/revoke-self", token, nil); err != nil && b.log != nil {
		b.log("vault: could not revoke a refused token; it stays valid until it expires", "err", err.Error())
	}
}

func seconds(d time.Duration) string {
	s := int64((d + time.Second - 1) / time.Second)
	if s < 1 {
		s = 1
	}
	return strconv.FormatInt(s, 10) + "s"
}

// withSelf runs f with the gateway's own token, re-logging in once on 403
// (expired or revoked token).
func (b *Backend) withSelf(ctx context.Context, f func(token string) (*secret, error)) (*secret, error) {
	tok, err := b.self.get(ctx)
	if err != nil {
		return nil, err
	}
	s, err := f(tok)
	var ae *apiError
	if err != nil && errors.As(err, &ae) && ae.Status == 403 && b.self.invalidate(tok) {
		if tok, err = b.self.get(ctx); err != nil {
			return nil, err
		}
		return f(tok)
	}
	return s, err
}

// loginSelf authenticates the gateway itself.
func (b *Backend) loginSelf(ctx context.Context) (string, time.Duration, error) {
	a := b.cfg.Auth
	var body map[string]any
	switch a.Method {
	case AuthAppRole:
		roleID, err := readFile(a.RoleIDFile)
		if err != nil {
			return "", 0, err
		}
		secretID, err := readFile(a.SecretIDFile)
		if err != nil {
			return "", 0, err
		}
		body = map[string]any{"role_id": roleID, "secret_id": secretID}
	case AuthKubernetes:
		jwt, err := readFile(a.TokenFile)
		if err != nil {
			return "", 0, err
		}
		body = map[string]any{"role": a.Role, "jwt": jwt}
	case AuthJWT:
		jwt, err := b.loginJWTAud("gateway", a.GatewayAudience, map[string]any{"wag_gateway": true})
		if err != nil {
			return "", 0, err
		}
		body = map[string]any{"role": a.Role, "jwt": jwt}
	}
	s, err := b.c.post(ctx, "auth/"+a.Mount+"/login", "", body)
	if err != nil {
		return "", 0, err
	}
	if s.Auth == nil || s.Auth.ClientToken == "" {
		return "", 0, errors.New("vault: login returned no token")
	}
	return s.Auth.ClientToken, time.Duration(s.Auth.LeaseDuration) * time.Second, nil
}

func readFile(p string) (string, error) {
	b, err := os.ReadFile(p) //nolint:gosec // administrator-supplied path
	if err != nil {
		return "", fmt.Errorf("vault: %w", err)
	}
	return strings.TrimSpace(string(b)), nil
}

func randomID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
