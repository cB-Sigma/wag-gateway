package config

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
	"go.yaml.in/yaml/v3"

	"github.com/cB-Sigma/wag-gateway/backend"
	jwtbackend "github.com/cB-Sigma/wag-gateway/backend/jwt"
	"github.com/cB-Sigma/wag-gateway/backend/upstream"
	"github.com/cB-Sigma/wag-gateway/people"
	"github.com/cB-Sigma/wag-gateway/policy"
	"github.com/cB-Sigma/wag-gateway/protectedresource"
	"github.com/cB-Sigma/wag-gateway/replay"
	"github.com/cB-Sigma/wag-gateway/server"
	"github.com/cB-Sigma/wag-gateway/signing"
	"github.com/cB-Sigma/wag-gateway/sshcert"
	"github.com/cB-Sigma/wag-gateway/wag"
	"github.com/cB-Sigma/wag-gateway/wag/keys"
)

// Deps are shared with backend factories.
type Deps struct {
	Issuer string
	Keys   *signing.Keyset
	Logger *slog.Logger
	// InsecureDev mirrors the top-level switch.
	InsecureDev bool
	// AddHandler mounts an extra HTTP handler (e.g. /ssh/sign).
	AddHandler func(pattern string, h http.Handler)
	// Verifier checks the gateway's own access tokens (for /ssh/sign).
	Verifier *protectedresource.Verifier
	Policy   func() *policy.Engine
	// SSHSigners collects backends that sign SSH certificates; if any are
	// registered, POST /ssh/sign is served.
	SSHSigners map[string]sshcert.Signer
}

// Factory builds a backend from its config node.
type Factory func(name string, node *yaml.Node, deps *Deps) (backend.Backend, error)

// JWTConfig is the configuration of a jwt backend (backends[].config).
type JWTConfig struct {
	// Subject is "prefixed" (default) or "original".
	Subject string `yaml:"subject"`
}

var factories = map[string]Factory{
	"jwt": func(name string, node *yaml.Node, d *Deps) (backend.Backend, error) {
		var c JWTConfig
		if err := DecodeNode(node, &c); err != nil {
			return nil, err
		}
		return jwtbackend.New(jwtbackend.Options{Name: name, Issuer: d.Issuer, Keys: d.Keys, Subject: c.Subject})
	},
}

// RegisterBackend adds a backend type. Call from init.
func RegisterBackend(typ string, f Factory) { factories[typ] = f }

// DecodeNode strictly decodes a backend config node (an absent node decodes
// to the zero value).
func DecodeNode(node *yaml.Node, v any) error {
	if node == nil || node.Kind == 0 {
		return nil
	}
	b, err := yaml.Marshal(node)
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	return dec.Decode(v)
}

// Runtime is a built gateway.
type Runtime struct {
	Handler http.Handler
	Listen  string
	TLS     *TLSConfig
	Logger  *slog.Logger
	Close   func()
}

// Build constructs everything from the configuration.
func Build(ctx context.Context, f *File, logger *slog.Logger) (*Runtime, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if f.Issuer == "" {
		return nil, errNoIssuer
	}
	if err := wag.ValidateIssuerIdentifier(f.Issuer); err != nil {
		if !f.InsecureDev || !strings.HasPrefix(f.Issuer, "http://") {
			return nil, fmt.Errorf("config: issuer: %w", err)
		}
	}
	if f.InsecureDev {
		logger.Warn("insecure_dev is enabled: http URLs and ephemeral keys are allowed; never use this in production")
	}
	var closers []func()
	closeAll := func() {
		for i := len(closers) - 1; i >= 0; i-- {
			closers[i]()
		}
	}

	// Signing keys.
	var ks *signing.Keyset
	var err error
	switch {
	case f.Signing.KeyFile != "":
		ks, err = signing.Load(f.Signing.KeyFile, f.Signing.PublishedKeyFiles...)
	case f.Signing.Generate && f.InsecureDev:
		logger.Warn("using an ephemeral signing key; issued tokens become unverifiable on restart")
		ks, err = signing.Generate(f.Signing.Algorithm)
	default:
		err = fmt.Errorf("config: signing.key_file is required (signing.generate needs insecure_dev)")
	}
	if err != nil {
		return nil, err
	}

	// Replay cache.
	var cache wag.ReplayCache
	var ready func(context.Context) error
	switch f.Replay.Type {
	case "memory":
		cache = replay.NewMemory(f.Replay.MemoryCapacity)
		logger.Info("replay cache: memory (run a single instance, or use redis)")
	case "redis":
		rc := f.Replay.Redis
		if rc.Addr == "" {
			return nil, fmt.Errorf("config: replay.redis.addr is required")
		}
		pw, err := readSecretFile(rc.PasswordFile)
		if err != nil {
			return nil, fmt.Errorf("config: replay.redis.password_file: %w", err)
		}
		// No automatic retries: a retried SET NX whose first attempt applied
		// would look like a replay.
		opts := &redis.Options{Addr: rc.Addr, Username: rc.Username, Password: pw, DB: rc.DB, MaxRetries: -1}
		if rc.TLS {
			opts.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		client := redis.NewClient(opts)
		closers = append(closers, func() { _ = client.Close() })
		r := replay.NewRedis(client, rc.Prefix)
		cache = r
		ready = r.Ping
	default:
		return nil, fmt.Errorf("config: unknown replay.type %q", f.Replay.Type)
	}

	// Registrations.
	regs := make([]wag.Registration, 0, len(f.Issuers))
	regNames := map[string]bool{}
	defaultResource := map[string]string{}
	for _, ic := range f.Issuers {
		// The Claude Tag profile has one documented issuer and JWKS URL.
		if ic.Profile == string(wag.ProfileClaudeTag) {
			if ic.Issuer == "" {
				ic.Issuer = "https://identity.anthropic.com/agents"
			}
			k := ic.Keys
			if !k.Discovery && k.JWKSURI == "" && k.JWKSFile == "" && k.JWKS.Kind == 0 {
				ic.Keys.JWKSURI = "https://identity.anthropic.com/agents/jwks.json"
			}
		}
		if !validName(ic.Name) || ic.Name == "wag" {
			return nil, fmt.Errorf("config: issuer name %q: use letters, digits, '.', '_' or '-' (and not wag)", ic.Name)
		}
		src, err := keySource(ic.Issuer, ic.Keys, f.InsecureDev)
		if err != nil {
			return nil, fmt.Errorf("config: issuer %q: %w", ic.Name, err)
		}
		reg := wag.Registration{
			Name: ic.Name, Issuer: ic.Issuer, Keys: src, Algorithms: ic.Algorithms,
			MaxAssertionLifetime: ic.MaxAssertionLifetime, AudTenants: ic.AudTenants, Profile: wag.Profile(ic.Profile),
		}
		if ic.Tenant != nil {
			reg.Tenant = &wag.TenantPin{Claim: ic.Tenant.Claim, Value: ic.Tenant.Value}
		}
		if ic.DefaultResource != "" {
			if err := policy.CheckResource(ic.DefaultResource); err != nil {
				return nil, fmt.Errorf("config: issuer %q: default_resource: %w", ic.Name, err)
			}
			defaultResource[ic.Name] = ic.DefaultResource
		}
		regs = append(regs, reg)
		regNames[ic.Name] = true
	}
	audiences := []string{f.Issuer}
	tokenEndpoint := strings.TrimSuffix(f.Issuer, "/") + f.TokenPath
	if f.AcceptTokenEndpointAudience {
		audiences = append(audiences, tokenEndpoint)
	}
	v, err := wag.New(regs, wag.Options{Audiences: audiences, ClockSkew: f.ClockSkew, Replay: cache, InsecureAllowHTTPIssuers: f.InsecureDev})
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if len(regs) == 0 && len(f.IdentityProviders) == 0 && len(f.EntraPeople) == 0 {
		logger.Warn("no issuers configured: every token request will be refused")
	}

	// Backends.
	localKeys, err := keys.NewStatic(ks.JWKS())
	if err != nil {
		return nil, err
	}
	extra := map[string]http.Handler{}
	var engine *policy.Engine
	var directory *people.Directory
	var clientSet *server.Clients
	var idjagInfo *idjagParts
	deps := &Deps{
		Issuer: f.Issuer, Keys: ks, Logger: logger, InsecureDev: f.InsecureDev,
		AddHandler: func(p string, h http.Handler) { extra[p] = h },
		Verifier:   &protectedresource.Verifier{Issuer: f.Issuer, AnyAudience: true, Keys: localKeys, AcceptPeople: true},
		Policy:     func() *policy.Engine { return engine },
		SSHSigners: map[string]sshcert.Signer{},
	}
	backends := map[string]backend.Backend{}
	backendNames := map[string]bool{}
	for _, bc := range f.Backends {
		fac, ok := factories[bc.Type]
		if !ok {
			return nil, fmt.Errorf("config: backend %q: unknown type %q (known: %s)", bc.Name, bc.Type, knownTypes())
		}
		if bc.Name == "" || backendNames[bc.Name] {
			return nil, fmt.Errorf("config: backend names must be unique and non-empty (%q)", bc.Name)
		}
		node := bc.Config
		b, err := fac(bc.Name, &node, deps)
		if err != nil {
			return nil, fmt.Errorf("config: backend %q: %w", bc.Name, err)
		}
		backends[bc.Name] = b
		backendNames[bc.Name] = true
	}

	var sshHandler *sshcert.Handler
	if len(deps.SSHSigners) > 0 {
		sshHandler = &sshcert.Handler{
			Verifier: deps.Verifier, Policy: deps.Policy, Signers: deps.SSHSigners,
			People:      func() *people.Directory { return directory },
			ClientKnown: func(id string) bool { return clientSet != nil && clientSet.Known(id) },
			IdentityProviderAllows: func(idp, iss, tenant, client string) bool {
				return idjagInfo != nil && idjagInfo.allows(idp, iss, tenant, client)
			},
			Log: func(msg string, args ...any) { logger.Info(msg, args...) },
		}
		extra["POST "+issuerPathOf(f.Issuer)+"/ssh/sign"] = sshHandler
	}

	// Policies.
	rules := make([]policy.Rule, 0, len(f.Policies))
	for _, pc := range f.Policies {
		rules = append(rules, policy.Rule{
			Name: pc.Name, Registration: pc.Issuer, IdentityProvider: pc.IdentityProvider, Resources: pc.Resources, TokenTTL: pc.TokenTTL,
			Backend: pc.Backend, Params: pc.Params, ExternalPolicy: externalFor(f, pc),
			Match: policy.Match{
				Workspace: pc.Match.Workspace, AgentID: pc.Match.AgentID, Subject: pc.Match.Sub,
				SubPrefix: pc.Match.SubPrefix, AudTenant: pc.Match.AudTenant, Claims: pc.Match.Claims,
				AllAgents: pc.Match.AllAgents, Users: pc.Match.Users, Clients: pc.Match.Clients, AllUsers: pc.Match.AllUsers,
			},
			Scopes: policy.Scopes{Allowed: pc.Scopes.Allowed, Default: pc.Scopes.Default, Mode: pc.Scopes.Mode},
		})
	}
	id, err := buildIDJAG(f, cache, regNames, logger)
	if err != nil {
		return nil, err
	}
	directory, clientSet, idjagInfo = id.people, id.clients, id
	engine, err = policy.NewEngine(rules, policy.Known{Registrations: regNames, IdentityProviders: id.idpNames, Backends: backendNames}, f.MaxTokenTTL)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if err := id.checkRules(engine, backends); err != nil {
		return nil, err
	}
	// A session policy narrows a role only if no other gateway policy reaches
	// the same role without it: the agent could simply ask for the other
	// policy. That is safe only when every backend involved tags sessions
	// with the policy, so the role's trust policy can tell them apart.
	type awsRoles interface {
		RoleFor(map[string]string) string
		Restricts(map[string]string) bool
		TagsPolicy() bool
	}
	byRole := map[string][]*policy.Rule{}
	for _, r := range engine.Rules() {
		if ab, ok := backends[r.Backend].(awsRoles); ok {
			k := roleKey(ab.RoleFor(r.Params))
			byRole[k] = append(byRole[k], r)
		}
	}
	for role, rs := range byRole {
		restricted, allTagged := false, true
		for _, r := range rs {
			ab := backends[r.Backend].(awsRoles)
			restricted = restricted || ab.Restricts(r.Params)
			allTagged = allTagged && ab.TagsPolicy()
		}
		if len(rs) > 1 && restricted && !allTagged {
			return nil, fmt.Errorf("config: role %s is reached by %d policies and some narrow it with a session policy; an agent could ask for the other policy instead. Give each policy its own role, or set session_tags: [policy] on every aws backend involved and condition the role's trust policy on aws:RequestTag/wag_policy", role, len(rs))
		}
	}
	// People and agents never share a role: a trust policy that admits one
	// would otherwise be one condition away from admitting the other, and a
	// role's permissions are written for one kind. A backend's role_arn is
	// an agents' role (people never fall back to it).
	type awsDefault interface{ DefaultRole() string }
	agentRoles := map[string]string{} // lower-cased role -> where
	for name, b := range backends {
		if ab, ok := b.(awsDefault); ok && ab.DefaultRole() != "" {
			agentRoles[roleKey(ab.DefaultRole())] = "role_arn of backend " + name
		}
	}
	for _, r := range engine.Rules() {
		if ab, ok := backends[r.Backend].(awsRoles); ok && !r.IsPerson() {
			agentRoles[roleKey(ab.RoleFor(r.Params))] = "agent policy " + r.Name
		}
	}
	for _, r := range engine.Rules() {
		if ab, ok := backends[r.Backend].(awsRoles); ok && r.IsPerson() {
			if where, shared := agentRoles[roleKey(ab.RoleFor(r.Params))]; shared {
				return nil, fmt.Errorf("config: policy %q for people uses role %s, which is also the %s; give people their own roles", r.Name, ab.RoleFor(r.Params), where)
			}
		}
	}

	// A federated token acts as the agent's (or person's) principal
	// everywhere in its workload identity pool, including generateAccessToken
	// on service accounts that impersonating backends rely on: never both in
	// one pool, whether the backends serve agents, people or both.
	type gcpPool interface {
		Pool() string
		ReturnsFederatedToken() bool
	}
	pools := map[string][2]bool{}
	for _, b := range backends {
		if gp, ok := b.(gcpPool); ok {
			m := pools[gp.Pool()]
			if gp.ReturnsFederatedToken() {
				m[0] = true
			} else {
				m[1] = true
			}
			pools[gp.Pool()] = m
		}
	}
	for p, m := range pools {
		if m[0] && m[1] {
			return nil, fmt.Errorf("config: gcp backends in pool %s both return federated tokens and impersonate; a federated token could impersonate the other backends' service accounts, use separate pools", p)
		}
	}

	// Every per-agent JWT the gateway signs for a downstream system shares
	// the issuer, the key and the "<registration>:<agent sub>" subject; only
	// the audience tells them apart. So no two backends of different types
	// may claim the same audience (a Vault login JWT must not be an AWS web
	// identity token), and no gateway access token may be issued for one.
	var reserved []string
	owner := map[string]string{}
	for _, bc := range f.Backends {
		ar, ok := backends[bc.Name].(backend.AudienceReserver)
		if !ok {
			continue
		}
		for _, a := range ar.ReservedAudiences() {
			k := strings.ToLower(strings.TrimSuffix(a, "/"))
			if prev, dup := owner[k]; dup && prev != bc.Type {
				return nil, fmt.Errorf("config: backends of types %s and %s both use the audience %q; give each its own", prev, bc.Type, a)
			}
			owner[k] = bc.Type
			reserved = append(reserved, a)
		}
	}
	for _, r := range engine.Rules() {
		if err := sshcert.CheckPolicy(r, deps.SSHSigners); err != nil {
			return nil, fmt.Errorf("config: %w", err)
		}
		if pc, ok := backends[r.Backend].(backend.PolicyChecker); ok {
			if err := pc.CheckPolicy(r.Name, r.TokenTTL, r.Params); err != nil {
				return nil, fmt.Errorf("config: policy %q: %w", r.Name, err)
			}
		}
		// upstream_scope caps the granted scopes, so it must be within them.
		// An agents' policy may only narrow the backend's own scope.
		if ub, ok := backends[r.Backend].(*upstream.Backend); ok {
			err := upstream.ScopeWithin(r.Params, r.Scopes.Allowed, "the policy's scopes.allowed")
			if err == nil {
				err = upstream.DefaultsOverlap(r.Params, r.Scopes.Default)
			}
			// extra_scopes_allowed is for scopes the upstream adds on its own
			// (profile, email), never for scopes a policy grants: those
			// must come only from the grant, through upstream_scope.
			for _, x := range ub.ExtraScopes() {
				if err == nil && (slices.Contains(r.Scopes.Allowed, x) || slices.Contains(wag.SplitScope(r.Params["upstream_scope"]), x)) {
					err = fmt.Errorf("backend %q lists %q in extra_scopes_allowed, but this policy grants it; extra scopes are only for scopes the upstream adds on its own", r.Backend, x)
				}
				if err == nil && x == "offline_access" {
					err = fmt.Errorf("backend %q lists offline_access in extra_scopes_allowed; the gateway never returns refresh tokens, so do not accept it", r.Backend)
				}
			}
			if cs := ub.ConfigScope(); err == nil && cs != nil && !r.IsPerson() {
				err = upstream.ScopeWithin(r.Params, cs, "the backend's scope")
			}
			if err != nil {
				return nil, fmt.Errorf("config: policy %q: %w", r.Name, err)
			}
		}
		if _, isJWT := backends[r.Backend].(*jwtbackend.Backend); !isJWT {
			continue
		}
		for _, res := range r.Resources {
			for _, a := range reserved {
				if strings.EqualFold(strings.TrimSuffix(res, "/"), strings.TrimSuffix(a, "/")) {
					return nil, fmt.Errorf("config: policy %q: resource %q is the audience of a backend's own credential; gateway access tokens for it could impersonate the gateway", r.Name, res)
				}
			}
		}
	}
	for _, name := range engine.AllAgentsRules() {
		logger.Warn("policy allows every agent of its issuer registration; narrow it by workspace or agent_id if you can", "policy", name)
	}

	pdps, err := buildExternalPolicies(f)
	if err != nil {
		return nil, err
	}
	if sshHandler != nil {
		sshHandler.External = server.SSHExternal(pdps, func(idp string) bool { return id.entraIssuer[idp] != "" })
	}
	srv, err := server.New(server.Config{
		Issuer: f.Issuer, TokenPath: f.TokenPath, Validator: v, Policy: engine, Backends: backends,
		DefaultResource: defaultResource, JWKS: ks.JWKS, RateLimit: f.RateLimit.PerSecond, RateBurst: f.RateLimit.Burst,
		Ready: ready, Logger: logger, Extra: extra, InsecureHTTPIssuer: f.InsecureDev,
		MaxDownstreamTTL: f.MaxDownstreamTokenTTL,
		IDJAG:            id.verifier, Clients: id.clients, People: id.people, IDJAGDefaultResource: id.defaultResource,
		ExternalPolicies: pdps, Entra: id.entra,
		EntraClientRate: f.EntraClientRateLimit.PerSecond, EntraClientBurst: f.EntraClientRateLimit.Burst,
	})
	if err != nil {
		closeAll()
		return nil, fmt.Errorf("config: %w", err)
	}

	// Warm remote key sources so misconfiguration shows at startup. Failures
	// are logged, not fatal: the issuer may come up later.
	for _, r := range append(regs, id.keySources...) {
		if rem, ok := r.Keys.(*keys.Remote); ok {
			if err := rem.Refresh(ctx); err != nil {
				logger.Warn("could not fetch issuer keys at startup", "issuer", r.Name, "err", err)
			}
		}
	}
	return &Runtime{Handler: srv, Listen: f.Listen, TLS: f.TLS, Logger: logger, Close: closeAll}, nil
}

func issuerPathOf(iss string) string {
	u, err := url.Parse(iss)
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(u.Path, "/")
}

func validName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-'
		if !ok {
			return false
		}
	}
	return true
}

func knownTypes() string { return strings.Join(BackendTypes(), ", ") }

// BackendTypes lists the registered backend types, sorted.
func BackendTypes() []string {
	var t []string
	for k := range factories {
		t = append(t, k)
	}
	sort.Strings(t)
	return t
}

func keySource(issuer string, k Keys, insecure bool) (keys.Source, error) {
	return keySourceMode(issuer, k, insecure, false)
}

// keySourceLoopback is keySource for identity providers: with insecure_dev,
// http is allowed only on localhost, 127.0.0.1 or [::1], for the issuer
// (discovery), jwks_uri and a discovered jwks_uri alike.
func keySourceLoopback(issuer string, k Keys, insecure bool) (keys.Source, error) {
	return keySourceMode(issuer, k, false, insecure)
}

func keySourceMode(issuer string, k Keys, allowHTTP, allowLoopbackHTTP bool) (keys.Source, error) {
	n := 0
	for _, set := range []bool{k.Discovery, k.JWKSURI != "", k.JWKSFile != "", k.JWKS.Kind != 0} {
		if set {
			n++
		}
	}
	if n != 1 {
		return nil, fmt.Errorf("keys: set exactly one of discovery, jwks_uri, jwks_file, jwks")
	}
	switch {
	case k.JWKSFile != "":
		b, err := os.ReadFile(k.JWKSFile)
		if err != nil {
			return nil, err
		}
		return keys.NewStatic(b)
	case k.JWKS.Kind != 0:
		var m any
		if err := k.JWKS.Decode(&m); err != nil {
			return nil, err
		}
		b, err := json.Marshal(m)
		if err != nil {
			return nil, err
		}
		return keys.NewStatic(b)
	}
	return keys.NewRemote(keys.RemoteOptions{
		Issuer: issuer, Discovery: k.Discovery, JWKSURI: k.JWKSURI,
		RefreshInterval: k.RefreshInterval, MinRefetchInterval: k.MinRefetchInterval, MaxStale: k.MaxStale,
		AllowHTTP: allowHTTP, AllowLoopbackHTTP: allowLoopbackHTTP,
	})
}

// shutdownTimeout bounds graceful shutdown.
const shutdownTimeout = 10 * time.Second

// ShutdownTimeout is exported for the command.
func ShutdownTimeout() time.Duration { return shutdownTimeout }

// roleKey identifies an IAM role for comparisons: the account and the role
// name (the last path segment), lower-cased. Role names are unique per
// account whatever their path, and case-insensitively, so two ARNs that
// differ only in partition, path or case name the same role here.
func roleKey(arn string) string {
	parts := strings.SplitN(arn, ":", 6) // arn:partition:iam::account:role/path/name
	if len(parts) != 6 {
		return strings.ToLower(arn)
	}
	name := parts[5]
	if i := strings.LastIndex(name, "/"); i >= 0 {
		name = name[i+1:]
	}
	return strings.ToLower(parts[4] + ":" + name)
}
