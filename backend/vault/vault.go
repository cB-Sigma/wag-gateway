package vault

import (
	"context"
	"crypto/rand"
	"encoding/base64"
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
	// Audience of login JWTs (jwt method). Must match the role's
	// bound_audiences. Default "vault".
	Audience string `yaml:"audience"`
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
}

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

// Mode returns the configured mode.
func (b *Backend) Mode() string { return b.cfg.Mode }

// Issue implements backend.Backend (token mode).
func (b *Backend) Issue(ctx context.Context, req *backend.Request) (*backend.Token, error) {
	if b.cfg.Mode != ModeToken {
		return nil, errors.New("vault: backend is in ssh mode; use it from /ssh/sign")
	}
	if b.cfg.Auth.Method == AuthJWT {
		return b.issueJWTLogin(ctx, req)
	}
	return b.issueChildToken(ctx, req)
}

// loginJWT signs a short login JWT for subject with extra claims.
func (b *Backend) loginJWT(sub string, extra map[string]any) (string, error) {
	now := b.now()
	c := map[string]any{
		"iss": b.issuer, "sub": sub, "aud": b.cfg.Auth.Audience,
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
	g := req.Grant
	jwt, err := b.loginJWT(req.Registration+":"+req.Agent.Subject, map[string]any{
		"wag_iss": req.Agent.Issuer, "wag_sub": req.Agent.Subject, "wag_tenant": req.Agent.Tenant,
		"wag_workspace": g.Workspace, "wag_agent_id": g.AgentID, "wag_aud_tenant": g.AudTenant,
		"wag_registration": req.Registration, "wag_policy": req.Policy, "wag_resource": req.Resource,
		"scope": strings.Join(req.Scopes, " "),
	})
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
	lease := time.Duration(s.Auth.LeaseDuration) * time.Second
	// The Vault role decides the TTL. Fail closed if it outlives the policy:
	// revoke the token and refuse rather than hand out a longer credential.
	if lease <= 0 || lease > req.TTL+time.Minute {
		_, _ = b.c.post(context.WithoutCancel(ctx), "auth/token/revoke-self", s.Auth.ClientToken, nil)
		return nil, fmt.Errorf("vault: role %q issues tokens for %s (0 = no expiry), longer than the policy's %s; lower the role's token_ttl/token_max_ttl", role, lease, req.TTL)
	}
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
	g := req.Grant
	body := map[string]any{
		"policies":         policies,
		"ttl":              strconv.FormatInt(int64(req.TTL/time.Second), 10) + "s",
		"explicit_max_ttl": strconv.FormatInt(int64(req.TTL/time.Second), 10) + "s",
		"renewable":        false,
		"display_name":     "wag-" + req.Registration,
		"meta": map[string]string{
			"wag_iss": req.Agent.Issuer, "wag_sub": req.Agent.Subject, "wag_tenant": req.Agent.Tenant,
			"wag_workspace": g.Workspace, "wag_agent_id": g.AgentID, "wag_registration": req.Registration,
			"wag_policy": req.Policy, "wag_resource": req.Resource,
		},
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
	lease := time.Duration(s.Auth.LeaseDuration) * time.Second
	if lease <= 0 || lease > req.TTL+time.Minute {
		_, _ = b.c.post(context.WithoutCancel(ctx), "auth/token/revoke-self", s.Auth.ClientToken, nil)
		return nil, fmt.Errorf("vault: created token lives %s, longer than the policy's %s", lease, req.TTL)
	}
	return &backend.Token{AccessToken: s.Auth.ClientToken, TokenType: "Bearer", ExpiresIn: lease, Scopes: req.Scopes}, nil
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
	if err != nil && errors.As(err, &ae) && ae.Status == 403 {
		b.self.invalidate()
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
		jwt, err := b.loginJWT("gateway", map[string]any{"wag_gateway": true})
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
