// Package config loads the gateway's YAML configuration and builds the
// validator, policy engine, backends and HTTP server from it.
//
// ${VAR} references in the file are replaced from the environment before
// parsing. Secrets should be passed as files (*_file fields) rather than
// inline values. Unknown fields are errors.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/cB-Sigma/wag-gateway/people"
)

// File is the top-level configuration.
type File struct {
	// Issuer is this gateway's issuer identifier; WAGs must name it in aud.
	Issuer string `yaml:"issuer"`
	// Listen address. Default ":8080".
	Listen string `yaml:"listen"`
	// TokenPath default "/token".
	TokenPath string `yaml:"token_path"`
	// AcceptTokenEndpointAudience also accepts the token endpoint URL as aud.
	AcceptTokenEndpointAudience bool `yaml:"accept_token_endpoint_audience"`
	// ClockSkew default 10s, at most 60s.
	ClockSkew time.Duration `yaml:"clock_skew"`
	// MaxTokenTTL caps every policy's token_ttl. Default 10m.
	MaxTokenTTL time.Duration `yaml:"max_token_ttl"`
	// MaxDownstreamTokenTTL caps tokens whose lifetime a downstream system
	// decides (Entra; upstreams with accept_downstream_lifetime). Default 2h.
	MaxDownstreamTokenTTL time.Duration `yaml:"max_downstream_token_ttl"`
	RateLimit             RateLimit     `yaml:"rate_limit"`
	// InsecureDev allows http:// URLs and an ephemeral signing key. Never in
	// production.
	InsecureDev bool `yaml:"insecure_dev"`
	// LogLevel: debug, info (default), warn, error.
	LogLevel string `yaml:"log_level"`

	Signing  Signing    `yaml:"signing"`
	Replay   Replay     `yaml:"replay"`
	Issuers  []Issuer   `yaml:"issuers"`
	Backends []Backend  `yaml:"backends"`
	Policies []Policy   `yaml:"policies"`
	TLS      *TLSConfig `yaml:"tls"`

	// ID-JAG: clients acting for people. identity_providers are the
	// enterprise IdPs whose ID-JAGs are trusted (kept apart from issuers,
	// which issue WAGs to agents); clients are the OAuth clients that
	// present them; users link people to local users.
	IdentityProviders []IdentityProvider `yaml:"identity_providers"`
	Clients           []Client           `yaml:"clients"`
	Users             []User             `yaml:"users"`
	IDJAG             IDJAGSettings      `yaml:"id_jag"`
	CIMD              CIMDSettings       `yaml:"cimd"`
	// EntraPeople are Microsoft Entra tenants whose signed-in people may be
	// acted for by a client presenting their Entra access token in an RFC
	// 8693 token exchange. Each entry is an identity provider for users'
	// links and policies for people, apart from identity_providers.
	EntraPeople []EntraPeople `yaml:"entra_people"`
	// EntraClientRateLimit limits token exchanges per authenticated client,
	// before the subject token is verified. Default 50/s and burst 100, each
	// independently; it can't be disabled.
	EntraClientRateLimit RateLimit `yaml:"entra_client_rate_limit"`

	// ExternalPolicies are policy decision points (OpenID AuthZEN or Open
	// Policy Agent) that can further restrict what policies allow.
	// ExternalPolicy names the one every policy uses unless it sets its own
	// (or "none").
	ExternalPolicies []ExternalPolicy `yaml:"external_policies"`
	ExternalPolicy   string           `yaml:"external_policy"`

	// PseudonymKeyFile holds the secret that keys the ids of email links
	// recorded in tokens and sent downstream (HMAC-SHA256). Required when a
	// user is linked by email; readable only by its owner; at least 32
	// bytes; the same on every instance and across restarts.
	PseudonymKeyFile string `yaml:"pseudonym_key_file"`
}

// ExternalPolicy is one policy decision point.
type ExternalPolicy struct {
	Name string `yaml:"name"`
	// Type: authzen or opa.
	Type string `yaml:"type"`
	// URL: the AuthZEN base URL, or the OPA rule's data API URL
	// (https://opa:8181/v1/data/wag/allow).
	URL     string        `yaml:"url"`
	Timeout time.Duration `yaml:"timeout"`
	// BearerTokenFile holds a token sent as Authorization: Bearer.
	BearerTokenFile string `yaml:"bearer_token_file"`
	// CAFile, CertFile, KeyFile: TLS trust and an mTLS client certificate.
	CAFile   string `yaml:"ca_file"`
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
	// CacheTTL caches allow decisions (off by default; at most 1m).
	CacheTTL time.Duration `yaml:"cache_ttl"`
	// MaxConcurrent bounds the requests in flight to this PDP (default 64).
	MaxConcurrent int `yaml:"max_concurrent"`
}

// IdentityProvider is an enterprise identity provider that issues ID-JAGs
// (one tenant of it, for a multi-tenant provider).
type IdentityProvider struct {
	Name   string `yaml:"name"`
	Issuer string `yaml:"issuer"`
	Keys   Keys   `yaml:"keys"`
	// Algorithms default to RS256 and ES256.
	Algorithms []string `yaml:"algorithms"`
	// MultiTenant and Tenant: for issuers shared by many tenants, the value
	// of the grant's tenant claim this entry trusts.
	MultiTenant          bool          `yaml:"multi_tenant"`
	Tenant               string        `yaml:"tenant"`
	AudTenants           []string      `yaml:"aud_tenants"`
	MaxAssertionLifetime time.Duration `yaml:"max_assertion_lifetime"`
	// TrustEmail allows users to be linked by verified email address.
	TrustEmail bool `yaml:"trust_email"`
	// EmailVerifiedByIssuer: email links match when the assertion carries
	// no email_verified (Claude-issued assertions name the address of the
	// person's Claude account and carry none). Needs trust_email; only on a
	// Claude issuer. The safety of an email link rests on users[].links.
	EmailVerifiedByIssuer bool `yaml:"email_verified_by_issuer"`
	// Clients that may present this provider's grants (default: any
	// registered client the grant names).
	Clients []string `yaml:"clients"`
	// Subjects / SubPrefix / Claims restrict which people.
	Subjects  []string            `yaml:"subjects"`
	SubPrefix string              `yaml:"sub_prefix"`
	Claims    map[string][]string `yaml:"claims"`
	// Scopes the provider's grants may carry (default: any) and the scope
	// granted when a grant has none.
	Scopes          []string `yaml:"scopes"`
	DefaultScope    string   `yaml:"default_scope"`
	DefaultResource string   `yaml:"default_resource"`
}

// UnmarshalYAML refuses list keys (and sub_prefix, default_scope,
// default_resource) that are present but null or empty: like an empty
// policy matcher, they would otherwise silently drop a restriction.
func (p *IdentityProvider) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.MappingNode {
		return fmt.Errorf("line %d: an identity provider must be a mapping", n.Line)
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		switch k.Value {
		case "clients", "subjects", "scopes", "claims", "aud_tenants", "algorithms", "sub_prefix", "default_scope", "default_resource", "tenant":
			empty := v.Tag == "!!null" || (v.Kind == yaml.ScalarNode && v.Value == "") ||
				(v.Kind != yaml.ScalarNode && len(v.Content) == 0)
			for _, item := range v.Content {
				if item.Kind == yaml.ScalarNode && item.Value == "" || item.Kind == yaml.SequenceNode && len(item.Content) == 0 {
					empty = true
				}
			}
			if empty {
				return fmt.Errorf("line %d: identity provider %s is empty; remove it or give values", k.Line, k.Value)
			}
		}
	}
	type plain IdentityProvider
	b, err := yaml.Marshal(n)
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	return dec.Decode((*plain)(p))
}

// EntraPeople is one Entra tenant whose people the gateway accepts, and the
// gateway's own application there.
type EntraPeople struct {
	Name string `yaml:"name"`
	// TenantID is the tenant's GUID.
	TenantID string `yaml:"tenant_id"`
	// Authority default https://login.microsoftonline.com.
	Authority string `yaml:"authority"`
	// AppID is the gateway's Entra application (client) id: the aud of the
	// accepted access tokens.
	AppID string `yaml:"app_id"`
	// Keys default to discovery from <authority>/<tenant>/v2.0.
	Keys Keys `yaml:"keys"`
	// Clients bind each calling Entra application (azp) to the one gateway
	// client that may present its tokens.
	Clients []EntraClient `yaml:"clients"`
	// Scopes, if set: the access token's scp must contain one of them (the
	// delegated scope the gateway's app exposes, e.g. access_as_user).
	Scopes []string `yaml:"scopes"`
	// TrustEmail links users by email too, only for members' tokens whose
	// email domain owner is verified (xms_edov). Off by default.
	TrustEmail bool `yaml:"trust_email"`
	// AllowGuests accepts guest users (acct 1, or no acct). Off by default:
	// only members (acct 0) are accepted.
	AllowGuests bool `yaml:"allow_guests"`
	// RateLimit per person and client. Default 1/s, burst 10.
	RateLimit RateLimit `yaml:"rate_limit"`
}

// UnmarshalYAML refuses keys that are present but null or empty, so an empty
// ${VAR} can't drop a restriction.
func (p *EntraPeople) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.MappingNode {
		return fmt.Errorf("line %d: an entra_people entry must be a mapping", n.Line)
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		switch k.Value {
		case "clients", "scopes", "authority", "tenant_id", "app_id", "name":
			empty := v.Tag == "!!null" || (v.Kind == yaml.ScalarNode && v.Value == "") ||
				(v.Kind != yaml.ScalarNode && len(v.Content) == 0)
			for _, item := range v.Content {
				if item.Kind == yaml.ScalarNode && item.Value == "" {
					empty = true
				}
			}
			if empty {
				return fmt.Errorf("line %d: entra_people %s is empty; remove it or give values", k.Line, k.Value)
			}
		}
	}
	type plain EntraPeople
	b, err := yaml.Marshal(n)
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	return dec.Decode((*plain)(p))
}

// EntraClient binds a calling Entra application to a client.
type EntraClient struct {
	Azp      string `yaml:"azp"`
	ClientID string `yaml:"client_id"`
	// MinAzpACR is the weakest authentication of the calling app the token
	// may record (azpacr): 0 public client, 1 secret, 2 certificate.
	// Default 1: tokens obtained by public clients are refused unless this
	// is set to 0.
	MinAzpACR *int `yaml:"min_azpacr"`
}

// Client is an OAuth client that presents ID-JAGs.
type Client struct {
	ClientID string `yaml:"client_id"`
	// AuthMethod: client_secret_basic or private_key_jwt.
	AuthMethod string `yaml:"auth_method"`
	// SecretFile holds the client secret (client_secret_basic).
	SecretFile string `yaml:"secret_file"`
	// Keys and Algorithms verify private_key_jwt assertions (discovery is
	// not used for clients).
	Keys       Keys     `yaml:"keys"`
	Algorithms []string `yaml:"algorithms"`
}

// User is a local user and the people linked to it.
type User struct {
	Name          string     `yaml:"name"`
	Links         []UserLink `yaml:"links"`
	SSHPrincipals []string   `yaml:"ssh_principals"`
}

// UserLink names one identity of a user: a subject, or a verified email at
// a provider with trust_email.
type UserLink struct {
	IdentityProvider string `yaml:"identity_provider"`
	Subject          string `yaml:"subject"`
	Email            string `yaml:"email"`
}

// IDJAGSettings are verifier-wide ID-JAG settings.
type IDJAGSettings struct {
	// RequireResource refuses grants without a resource claim.
	RequireResource bool `yaml:"require_resource"`
	// MaxAssertionLifetime default 5m.
	MaxAssertionLifetime time.Duration `yaml:"max_assertion_lifetime"`
	// MaxClientAssertionLifetime bounds private_key_jwt assertions. Default 5m.
	MaxClientAssertionLifetime time.Duration `yaml:"max_client_assertion_lifetime"`
}

// CIMDSettings accept ID-JAG clients whose client_id is the https URL of a
// Client ID Metadata Document (draft-ietf-oauth-client-id-metadata-document)
// instead of a registered client. Off by default.
type CIMDSettings struct {
	Enabled bool `yaml:"enabled"`
	// AllowedHosts restricts client_id (and jwks_uri) hosts: exact names, or
	// "*.example.com" for any subdomain. Required when enabled.
	AllowedHosts []string `yaml:"allowed_hosts"`
	// AllowQuery permits a query in client_id URLs.
	AllowQuery bool `yaml:"allow_query"`
	// AllowLoopback permits localhost client_ids over http (needs insecure_dev).
	AllowLoopback bool `yaml:"allow_loopback"`
	// MaxDocumentBytes default 5120; FetchTimeout default 5s;
	// MinCacheTTL default 5m; MaxCacheTTL default 24h.
	MaxDocumentBytes int64         `yaml:"max_document_bytes"`
	FetchTimeout     time.Duration `yaml:"fetch_timeout"`
	MinCacheTTL      time.Duration `yaml:"min_cache_ttl"`
	MaxCacheTTL      time.Duration `yaml:"max_cache_ttl"`
	// DeniedClients are refused (revoke one document client).
	DeniedClients []string `yaml:"denied_clients"`
	// RateLimit per client_id host before documents are fetched (default
	// 5/s, burst 20; ten times that in total).
	RateLimit RateLimit `yaml:"rate_limit"`
}

// TLSConfig serves HTTPS directly. Usually TLS terminates at a proxy.
type TLSConfig struct {
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
}

// RateLimit is per issuer registration.
type RateLimit struct {
	PerSecond float64 `yaml:"per_second"`
	Burst     int     `yaml:"burst"`
}

// Signing configures the gateway's own keys.
type Signing struct {
	// KeyFile is the active PEM private key (P-256 or Ed25519).
	KeyFile string `yaml:"key_file"`
	// PublishedKeyFiles are older keys still published during rotation.
	PublishedKeyFiles []string `yaml:"published_key_files"`
	// Generate an ephemeral key (insecure_dev only).
	Generate bool `yaml:"generate"`
	// Algorithm for a generated key: ES256 (default) or EdDSA.
	Algorithm string `yaml:"algorithm"`
}

// Replay configures the jti cache.
type Replay struct {
	// Type: memory (default; single instance only) or redis.
	Type           string `yaml:"type"`
	MemoryCapacity int    `yaml:"memory_capacity"`
	Redis          Redis  `yaml:"redis"`
}

// Redis connection settings.
type Redis struct {
	Addr         string `yaml:"addr"`
	Username     string `yaml:"username"`
	PasswordFile string `yaml:"password_file"`
	DB           int    `yaml:"db"`
	TLS          bool   `yaml:"tls"`
	Prefix       string `yaml:"prefix"`
}

// Issuer is a Workload Identity Provider registration.
type Issuer struct {
	Name                 string        `yaml:"name"`
	Issuer               string        `yaml:"issuer"`
	Profile              string        `yaml:"profile"`
	Keys                 Keys          `yaml:"keys"`
	Algorithms           []string      `yaml:"algorithms"`
	MaxAssertionLifetime time.Duration `yaml:"max_assertion_lifetime"`
	Tenant               *Tenant       `yaml:"tenant"`
	AudTenants           []string      `yaml:"aud_tenants"`
	DefaultResource      string        `yaml:"default_resource"`
}

// Tenant pins a claim value.
type Tenant struct {
	Claim string `yaml:"claim"`
	Value string `yaml:"value"`
}

// Keys selects exactly one key source.
type Keys struct {
	Discovery          bool          `yaml:"discovery"`
	JWKSURI            string        `yaml:"jwks_uri"`
	JWKSFile           string        `yaml:"jwks_file"`
	JWKS               yaml.Node     `yaml:"jwks"`
	RefreshInterval    time.Duration `yaml:"refresh_interval"`
	MinRefetchInterval time.Duration `yaml:"min_refetch_interval"`
	MaxStale           time.Duration `yaml:"max_stale"`
}

// Backend is a named backend; Config is type-specific.
type Backend struct {
	Name   string    `yaml:"name"`
	Type   string    `yaml:"type"`
	Config yaml.Node `yaml:"config"`
}

// Policy is a rule.
type Policy struct {
	Name   string `yaml:"name"`
	Issuer string `yaml:"issuer"` // registration name (policies for agents)
	// IdentityProvider makes this a policy for people (ID-JAG).
	IdentityProvider string            `yaml:"identity_provider"`
	Match            Match             `yaml:"match"`
	Resources        []string          `yaml:"resources"`
	Scopes           Scopes            `yaml:"scopes"`
	TokenTTL         time.Duration     `yaml:"token_ttl"`
	Backend          string            `yaml:"backend"`
	Params           map[string]string `yaml:"params"`
	// ExternalPolicy overrides the top-level external_policy for this
	// policy: a name from external_policies, or "none".
	ExternalPolicy string `yaml:"external_policy"`
}

// Match narrows a policy.
type Match struct {
	Workspace []string            `yaml:"workspace"`
	AgentID   []string            `yaml:"agent_id"`
	Sub       []string            `yaml:"sub"`
	SubPrefix []string            `yaml:"sub_prefix"`
	AudTenant []string            `yaml:"aud_tenant"`
	Claims    map[string][]string `yaml:"claims"`
	AllAgents bool                `yaml:"all_agents"`
	// People: local user names and the clients that may act for them.
	Users    []string `yaml:"users"`
	Clients  []string `yaml:"clients"`
	AllUsers bool     `yaml:"all_users"`
}

// UnmarshalYAML refuses matcher keys that are present but null or empty:
// "workspace:" or "workspace: []" (for example from an empty ${VAR}) would
// otherwise silently drop that restriction and widen the policy.
func (m *Match) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.MappingNode {
		return fmt.Errorf("line %d: match must be a mapping", n.Line)
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		switch k.Value {
		case "workspace", "agent_id", "sub", "sub_prefix", "aud_tenant", "claims", "users", "clients":
			if v.Tag == "!!null" || len(v.Content) == 0 {
				return fmt.Errorf("line %d: match.%s is empty; remove it or list values", k.Line, k.Value)
			}
			for _, item := range v.Content {
				if item.Kind == yaml.ScalarNode && item.Value == "" {
					return fmt.Errorf("line %d: match.%s contains an empty value", item.Line, k.Value)
				}
				if item.Kind == yaml.SequenceNode && len(item.Content) == 0 {
					return fmt.Errorf("line %d: match.%s has an empty list", item.Line, k.Value)
				}
			}
		}
	}
	type plain Match
	b, err := yaml.Marshal(n)
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	return dec.Decode((*plain)(m))
}

// Scopes configures scopes.
type Scopes struct {
	Allowed []string `yaml:"allowed"`
	Default []string `yaml:"default"`
	Mode    string   `yaml:"mode"`
}

var envRef = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// Parse expands ${VAR} references and decodes YAML strictly.
func Parse(b []byte) (*File, error) {
	var missing, bad []string
	lines := bytes.Split(b, []byte("\n"))
	for i, line := range lines {
		if bytes.HasPrefix(bytes.TrimSpace(line), []byte("#")) {
			continue // comments are not expanded
		}
		lines[i] = envRef.ReplaceAllFunc(line, func(m []byte) []byte {
			name := string(envRef.FindSubmatch(m)[1])
			v, ok := os.LookupEnv(name)
			switch {
			case !ok:
				missing = append(missing, name)
			case v == "" || strings.ContainsAny(v, "\r\n"):
				// An empty value would silently remove whatever it fills in;
				// a newline could inject YAML structure.
				bad = append(bad, name)
			}
			return []byte(v)
		})
	}
	b = bytes.Join(lines, []byte("\n"))
	if len(missing) > 0 {
		return nil, fmt.Errorf("config: environment variables not set: %v", missing)
	}
	if len(bad) > 0 {
		return nil, fmt.Errorf("config: environment variables are empty or contain line breaks: %v", bad)
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	var f File
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err == nil {
		return nil, errors.New("config: the file must contain a single YAML document")
	}
	f.applyEnv()
	f.defaults()
	return &f, nil
}

// Load reads and parses a file.
func Load(path string) (*File, error) {
	b, err := os.ReadFile(path) //nolint:gosec // administrator-supplied path
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	return Parse(b)
}

func (f *File) applyEnv() {
	if v := os.Getenv("WAG_LISTEN"); v != "" {
		f.Listen = v
	}
	if v := os.Getenv("WAG_ISSUER"); v != "" {
		f.Issuer = v
	}
	if v := os.Getenv("WAG_LOG_LEVEL"); v != "" {
		f.LogLevel = v
	}
}

func (f *File) defaults() {
	if f.Listen == "" {
		f.Listen = ":8080"
	}
	if f.TokenPath == "" {
		f.TokenPath = "/token"
	}
	if f.MaxTokenTTL == 0 {
		f.MaxTokenTTL = 10 * time.Minute
	}
	if f.Replay.Type == "" {
		f.Replay.Type = "memory"
	}
	if len(f.Backends) == 0 {
		f.Backends = []Backend{{Name: "default", Type: "jwt"}}
	}
	for i := range f.Policies {
		if f.Policies[i].Backend == "" {
			f.Policies[i].Backend = "default"
		}
	}
}

// readPseudonymKey reads pseudonym_key_file: a regular file no one but its
// owner (and, for Kubernetes fsGroup mounts, its group, read-only) can
// access, holding at least people.MinPseudonymKey bytes once a trailing
// newline is removed, and not trivially weak.
func readPseudonymKey(path string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	// Non-blocking where possible, so a FIFO can't stall startup; it is
	// refused below.
	f, err := os.OpenFile(path, keyOpenFlags, 0) //nolint:gosec // administrator-supplied path
	if err != nil {
		return nil, fmt.Errorf("config: pseudonym_key_file: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat() // the file read below, not a path that could change
	if err != nil {
		return nil, fmt.Errorf("config: pseudonym_key_file: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("config: pseudonym_key_file %s is not a regular file", path)
	}
	if err := checkKeyAccess(f, fi); err != nil {
		return nil, fmt.Errorf("config: pseudonym_key_file %s %w", path, err)
	}
	const maxKey = 64 << 10
	b, err := io.ReadAll(io.LimitReader(f, maxKey+1))
	if err != nil {
		return nil, fmt.Errorf("config: pseudonym_key_file: %w", err)
	}
	if len(b) > maxKey {
		return nil, fmt.Errorf("config: pseudonym_key_file %s is larger than 64 KiB", path)
	}
	// One trailing newline (from echo or an editor), not every trailing CR
	// or LF byte: a raw binary key may end in one.
	if bytes.HasSuffix(b, []byte("\r\n")) {
		b = b[:len(b)-2]
	} else if bytes.HasSuffix(b, []byte("\n")) {
		b = b[:len(b)-1]
	}
	distinct := map[byte]bool{}
	for _, c := range b {
		distinct[c] = true
	}
	if len(b) < people.MinPseudonymKey || len(bytes.TrimSpace(b)) == 0 || len(distinct) < 12 {
		return nil, fmt.Errorf("config: pseudonym_key_file must hold at least %d random bytes (one trailing newline is ignored; for hex, use 64 digits: openssl rand -hex 32), e.g. from: head -c 32 /dev/urandom | base64", people.MinPseudonymKey)
	}
	return b, nil
}

func readSecretFile(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	b, err := os.ReadFile(path) //nolint:gosec // administrator-supplied path
	if err != nil {
		return "", err
	}
	return string(bytes.TrimRight(b, "\r\n")), nil
}

var errNoIssuer = errors.New("config: issuer (this gateway's issuer identifier) is required")
