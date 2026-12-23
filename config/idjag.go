package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/cB-Sigma/oauth-wag/go/cimd"
	"github.com/cB-Sigma/oauth-wag/go/idjag"
	"golang.org/x/time/rate"

	"github.com/cB-Sigma/wag-gateway/backend"
	jwtbackend "github.com/cB-Sigma/wag-gateway/backend/jwt"
	"github.com/cB-Sigma/wag-gateway/backend/upstream"
	"github.com/cB-Sigma/wag-gateway/entrapeople"
	"github.com/cB-Sigma/wag-gateway/people"
	"github.com/cB-Sigma/wag-gateway/policy"
	"github.com/cB-Sigma/wag-gateway/replay"
	"github.com/cB-Sigma/wag-gateway/server"
	"github.com/cB-Sigma/wag-gateway/wag"
)

// idjagParts is the ID-JAG half of the gateway; all nil without
// identity_providers.
type idjagParts struct {
	verifier        *idjag.Verifier
	clients         *server.Clients
	people          *people.Directory
	defaultResource map[string]string
	idpNames        map[string]bool
	idpScopes       map[string][]string
	idpIssuer       map[string]string
	idpTenant       map[string]string
	idpClients      map[string][]string // nil: any client
	clientIDs       map[string]bool
	cimd            *cimd.Settings // nil unless metadata-document clients are enabled
	cimdX           *server.CIMD
	keySources      []wag.Registration // for warming remote keys at startup
	entra           *entrapeople.Verifier
	entraIssuer     map[string]string // entra_people name -> issuer
	entraAppID      map[string]string // entra_people name -> app_id
}

func buildIDJAG(f *File, cache wag.ReplayCache, wagRegs map[string]bool, logger *slog.Logger) (*idjagParts, error) {
	id := &idjagParts{idpNames: map[string]bool{}, idpScopes: map[string][]string{}, idpIssuer: map[string]string{}, idpTenant: map[string]string{}, idpClients: map[string][]string{}, clientIDs: map[string]bool{}, defaultResource: map[string]string{}}
	fail := func(format string, a ...any) (*idjagParts, error) {
		return nil, fmt.Errorf("config: "+format, a...)
	}
	if len(f.IdentityProviders) == 0 && len(f.EntraPeople) == 0 {
		switch {
		case f.EntraClientRateLimit != (RateLimit{}):
			return fail("entra_client_rate_limit is for entra_people")
		case len(f.Clients) > 0 || len(f.Users) > 0 || f.CIMD.Enabled || f.PseudonymKeyFile != "":
			return fail("clients, users, cimd and pseudonym_key_file are for ID-JAGs (or entra_people); configure identity_providers or entra_people too")
		}
		for _, p := range f.Policies {
			if p.IdentityProvider != "" {
				return fail("policy %q names identity_provider %q, but no identity_providers are configured", p.Name, p.IdentityProvider)
			}
		}
		return id, nil
	}
	if len(f.IdentityProviders) == 0 && f.CIMD.Enabled {
		return fail("cimd is for ID-JAG clients; entra_people need registered clients")
	}
	if len(f.Clients) == 0 && !f.CIMD.Enabled {
		return fail("identity_providers and entra_people need clients (or cimd, for ID-JAGs): a grant is presented by an authenticated client")
	}
	entraNames := map[string]bool{}
	for _, ec := range f.EntraPeople {
		entraNames[ec.Name] = true
	}

	// Issuer URLs of both kinds: one issuer is either a workload identity
	// provider or an enterprise identity provider, never both (only typ
	// would then tell its grants apart), and no client may be named after
	// one.
	issuerURLs := map[string]string{}
	for _, ic := range f.Issuers {
		iss := ic.Issuer
		if iss == "" && ic.Profile == string(wag.ProfileClaudeTag) {
			iss = "https://identity.anthropic.com/agents"
		}
		issuerURLs[normIssuer(iss)] = "issuer " + ic.Name
	}
	for _, ic := range f.IdentityProviders {
		if prev, dup := issuerURLs[normIssuer(ic.Issuer)]; dup && strings.HasPrefix(prev, "issuer ") {
			return fail("identity provider %q has the same issuer as %s; an issuer is either a workload identity provider or an enterprise identity provider", ic.Name, prev)
		}
		issuerURLs[normIssuer(ic.Issuer)] = "identity provider " + ic.Name
		if ic.EmailVerifiedByIssuer && !isClaudeIssuer(ic.Issuer, f.InsecureDev) {
			return fail("identity provider %q: email_verified_by_issuer is only for Claude-issued assertions (an issuer https://identity.anthropic.com/issuers/<id>); an identity provider's email may be any address its administrators set", ic.Name)
		}
	}
	for _, ec := range f.EntraPeople {
		iss := normIssuer(entrapeople.IssuerFor(entraAuthority(ec), strings.ToLower(ec.TenantID)))
		if prev, dup := issuerURLs[iss]; dup {
			return fail("entra_people %q: the tenant's issuer is also that of %s", ec.Name, prev)
		}
		issuerURLs[iss] = "entra_people " + ec.Name
	}

	// Clients. Assertions name the issuer identifier alone (rfc7523bis).
	audiences := []string{f.Issuer}
	var clients []*server.Client
	for _, cc := range f.Clients {
		if cc.ClientID == "" || id.clientIDs[cc.ClientID] || strings.TrimSpace(cc.ClientID) != cc.ClientID || len(cc.ClientID) > 255 {
			return fail("client ids must be unique, non-empty, at most 255 characters and without surrounding spaces (%q)", cc.ClientID)
		}
		if strings.HasPrefix(strings.ToLower(cc.ClientID), "wag:") {
			return fail("client %q: ids starting with wag: are reserved for agents' tokens", cc.ClientID)
		}
		if what, ok := issuerURLs[normIssuer(cc.ClientID)]; ok {
			return fail("client %q: the id is the issuer of %s", cc.ClientID, what)
		}
		id.clientIDs[cc.ClientID] = true
		var c *server.Client
		var err error
		hasKeys := cc.Keys.Discovery || cc.Keys.JWKSURI != "" || cc.Keys.JWKSFile != "" || cc.Keys.JWKS.Kind != 0
		switch cc.AuthMethod {
		case server.AuthClientSecretBasic:
			if hasKeys || len(cc.Algorithms) > 0 {
				return fail("client %q: keys and algorithms are for private_key_jwt", cc.ClientID)
			}
			secret, rerr := readSecretFile(cc.SecretFile)
			if rerr != nil || cc.SecretFile == "" {
				return fail("client %q: secret_file is required and must be readable", cc.ClientID)
			}
			c, err = server.NewSecretClient(cc.ClientID, secret)
		case server.AuthPrivateKeyJWT:
			if cc.SecretFile != "" {
				return fail("client %q: secret_file is for client_secret_basic", cc.ClientID)
			}
			if cc.Keys.Discovery {
				return fail("client %q: discovery is not available for client keys; use jwks_uri, jwks_file or jwks", cc.ClientID)
			}
			if len(cc.Algorithms) == 0 {
				cc.Algorithms = []string{"ES256"}
			}
			for _, a := range cc.Algorithms {
				if !slices.Contains([]string{"ES256", "ES384", "ES512", "RS256", "PS256", "EdDSA"}, a) {
					return fail("client %q: algorithm %q is not supported", cc.ClientID, a)
				}
			}
			src, kerr := keySource("", cc.Keys, f.InsecureDev)
			if kerr != nil {
				return fail("client %q: %v", cc.ClientID, kerr)
			}
			c, err = server.NewKeyClient(cc.ClientID, wag.ClientKeys{Keys: src, Algorithms: cc.Algorithms})
			id.keySources = append(id.keySources, wag.Registration{Name: "client " + cc.ClientID, Keys: src})
		default:
			return fail("client %q: auth_method must be client_secret_basic or private_key_jwt", cc.ClientID)
		}
		if err != nil {
			return fail("client %q: %v", cc.ClientID, err)
		}
		clients = append(clients, c)
	}
	var err error
	if f.IDJAG.MaxClientAssertionLifetime < 0 || f.IDJAG.MaxClientAssertionLifetime > wag.MaxClientAssertionLifetime {
		return fail("id_jag.max_client_assertion_lifetime must be at most %s", wag.MaxClientAssertionLifetime)
	}
	// With the in-memory store, each private_key_jwt client keeps its
	// assertion jtis in its own store (sized below), apart from the grants'
	// store and from other clients. With Redis they share the one store.
	clientCache := cache
	if f.Replay.Type == "memory" {
		nKey := 0
		for _, c := range clients {
			if c.Method == server.AuthPrivateKeyJWT {
				nKey++
			}
		}
		capacity := f.Replay.MemoryCapacity
		if capacity <= 0 {
			capacity = 1_000_000
		}
		for _, c := range clients {
			if c.Method == server.AuthPrivateKeyJWT {
				c.Replay = replay.NewMemory(max(capacity/max(nKey, 1), 10_000))
			}
		}
		if nKey*10_000 > capacity {
			logger.Warn("many private_key_jwt clients: each keeps at least 10000 assertion ids in memory, more than replay.memory_capacity in total",
				"clients", nKey, "memory_capacity", capacity)
		}
	}
	id.clients, err = server.NewClients(clients, wag.ClientAssertionOptions{
		Audiences: audiences, MaxLifetime: f.IDJAG.MaxClientAssertionLifetime, ClockSkew: f.ClockSkew, Replay: clientCache,
	})
	if err != nil {
		return fail("%v", err)
	}

	// Resources governed for people: those of the policies for people.
	var resources []string
	for _, p := range f.Policies {
		if p.IdentityProvider == "" || entraNames[p.IdentityProvider] {
			continue
		}
		for _, r := range p.Resources {
			if !slices.Contains(resources, r) {
				resources = append(resources, r)
			}
		}
	}
	if len(resources) == 0 && len(f.IdentityProviders) > 0 {
		return fail("identity_providers are configured but no policy for people (identity_provider) lists resources")
	}

	// Metadata-document clients.
	if !f.CIMD.Enabled && (len(f.CIMD.AllowedHosts) > 0 || len(f.CIMD.DeniedClients) > 0 || f.CIMD.AllowQuery ||
		f.CIMD.AllowLoopback || f.CIMD.MaxDocumentBytes != 0 || f.CIMD.FetchTimeout != 0 || f.CIMD.MinCacheTTL != 0 ||
		f.CIMD.MaxCacheTTL != 0 || f.CIMD.RateLimit != (RateLimit{})) {
		return fail("cimd settings are present but cimd.enabled is false")
	}
	if f.CIMD.Enabled {
		// Identifiers a client_id may not equal: every resource, every
		// issuer, this server's issuer and token endpoint.
		var trusted []string
		for _, p := range f.Policies {
			trusted = append(trusted, p.Resources...)
		}
		trusted = append(trusted, f.Issuer, strings.TrimSuffix(f.Issuer, "/")+f.TokenPath)
		for iss := range issuerURLs {
			trusted = append(trusted, iss)
		}
		cs, err := cimdSettings(f, trusted)
		if err != nil {
			return fail("cimd: %v", err)
		}
		// Assertion jtis go to their own store (keys are prefixed apart
		// from grants' and registered clients' anyway).
		// Every document client shares this store; the rate limits below
		// bound how fast one client can fill it.
		cimdCache := cache
		if f.Replay.Type == "memory" {
			cimdCache = replay.NewMemory(f.Replay.MemoryCapacity)
		}
		// The rate limit is charged only when a document or key set is
		// actually fetched, so requests for cached clients (and forged
		// requests naming them) never spend it.
		limit := newHostLimiter(f.CIMD.RateLimit)
		docClient := limitedClient(cimd.NewSafeHTTPClient(cimd.FetchOptions{MaxBytes: cs.MaxDocumentBytes,
			Timeout: cs.FetchTimeout, AllowLoopback: cs.AllowLoopback}), limit)
		keyClient := limitedClient(cimd.NewSafeHTTPClient(cimd.FetchOptions{MaxBytes: cs.MaxJWKSBytes,
			Timeout: cs.FetchTimeout, AllowLoopback: cs.AllowLoopback}), limit)
		resolver, err := cimd.NewResolver(cs, cimd.ResolverOptions{HTTPClient: docClient})
		if err != nil {
			return fail("cimd: %v", err)
		}
		auth, err := cimd.NewAuthenticator(cs, cimdCache, cimd.AuthOptions{HTTPClient: keyClient})
		if err != nil {
			return fail("cimd: %v", err)
		}
		trustedNorm := map[string]bool{}
		for _, t := range trusted {
			trustedNorm[server.NormURL(t)] = true
		}
		denied := map[string]bool{}
		for _, d := range f.CIMD.DeniedClients {
			if cimd.CheckClientID(d, cs) != nil {
				return fail("cimd.denied_clients: %q is not a client_id that cimd would accept", d)
			}
			denied[server.NormURL(d)] = true
		}
		id.clients.SetCIMD(&server.CIMD{Settings: cs, Resolver: resolver, Auth: auth, Trusted: trustedNorm, Denied: denied})
		id.cimdX = &server.CIMD{Settings: cs, Trusted: trustedNorm, Denied: denied}
		id.cimd = cs
		for c := range id.clientIDs {
			if cimd.CheckClientID(c, cs) == nil {
				// Otherwise removing the registration would silently turn
				// it into a document client.
				return fail("client %q: a registered client id may not be a client_id URL that cimd accepts (its host is in cimd.allowed_hosts)", c)
			}
		}
	}

	// Identity providers.
	var regs []idjag.Registration
	dirIDPs := map[string]people.IdentityProvider{}
	// Names are unique ignoring case, so "Corp" and "corp" are not two
	// identity providers (or an identity provider and an issuer).
	taken := map[string]bool{}
	for n := range wagRegs {
		taken[strings.ToLower(n)] = true
	}
	for _, ic := range f.IdentityProviders {
		if !validName(ic.Name) || taken[strings.ToLower(ic.Name)] {
			return fail("identity provider name %q: use letters, digits, '.', '_' or '-', unique across issuers and identity_providers, ignoring case", ic.Name)
		}
		id.idpNames[ic.Name] = true
		taken[strings.ToLower(ic.Name)] = true
		src, err := keySourceLoopback(ic.Issuer, ic.Keys, f.InsecureDev)
		if err != nil {
			return fail("identity provider %q: %v", ic.Name, err)
		}
		id.keySources = append(id.keySources, wag.Registration{Name: ic.Name, Keys: src})
		for _, c := range ic.Clients {
			if !id.knownClient(c) {
				return fail("identity provider %q: client %q is not in clients", ic.Name, c)
			}
		}
		pol := &idjag.Policy{Subjects: ic.Subjects, Claims: ic.Claims, SubjectPrefix: ic.SubPrefix, DefaultScope: ic.DefaultScope}
		if ic.Clients != nil {
			pol.Clients = ic.Clients
		}
		id.idpScopes[ic.Name] = ic.Scopes
		id.idpIssuer[ic.Name] = ic.Issuer
		id.idpTenant[ic.Name] = ic.Tenant
		id.idpClients[ic.Name] = ic.Clients
		if ic.Scopes != nil {
			for _, sc := range ic.Scopes {
				if p, err := wag.ParseScope(sc); err != nil || len(p) != 1 {
					return fail("identity provider %q: invalid scope %q", ic.Name, sc)
				}
			}
			pol.Scopes = ic.Scopes
		}
		if ic.DefaultResource != "" {
			if !slices.Contains(resources, ic.DefaultResource) {
				return fail("identity provider %q: default_resource must be a resource of a policy for people", ic.Name)
			}
			id.defaultResource[ic.Name] = ic.DefaultResource
		}
		regs = append(regs, idjag.Registration{
			ID: ic.Name, Issuer: ic.Issuer, Keys: src, Algorithms: ic.Algorithms, MultiTenant: ic.MultiTenant,
			Tenant: ic.Tenant, AudTenants: ic.AudTenants, MaxLifetime: ic.MaxAssertionLifetime,
			TrustEmail: ic.TrustEmail, Policy: pol,
		})
		dirIDPs[ic.Name] = people.IdentityProvider{TrustEmail: ic.TrustEmail, EmailVerifiedByIssuer: ic.EmailVerifiedByIssuer}
	}
	// go/idjag applies no defaults or upper bounds: use the gateway's.
	if f.IDJAG.MaxAssertionLifetime < 0 || f.IDJAG.MaxAssertionLifetime > wag.MaxAssertionLifetimeCap {
		return fail("id_jag.max_assertion_lifetime must be between 0 (the default, 5m) and %s", wag.MaxAssertionLifetimeCap)
	}
	for _, ic := range f.IdentityProviders {
		if ic.MaxAssertionLifetime < 0 || ic.MaxAssertionLifetime > wag.MaxAssertionLifetimeCap {
			return fail("identity provider %q: max_assertion_lifetime must be between 0 and %s", ic.Name, wag.MaxAssertionLifetimeCap)
		}
	}
	skew, maxLife := f.ClockSkew, f.IDJAG.MaxAssertionLifetime
	if skew == 0 {
		skew = wag.DefaultClockSkew
	}
	if maxLife == 0 {
		maxLife = wag.DefaultIDJAGMaxLifetime
	}
	if len(f.IdentityProviders) > 0 {
		id.verifier, err = idjag.New(idjag.Options{
			Issuer: f.Issuer, Resources: resources, RequireResource: f.IDJAG.RequireResource,
			MaxLifetime: maxLife, ClockSkew: skew, Replay: cache,
			// Development only: identity providers at http://localhost,
			// 127.0.0.1 or [::1] (mock IdPs). Any other http issuer is refused.
			AllowLoopbackHTTP: f.InsecureDev,
		}, regs)
		if err != nil {
			return fail("identity_providers: %v", err)
		}
	}
	if err := id.buildEntra(f, wagRegs, dirIDPs, skew); err != nil {
		return nil, err
	}

	// Users.
	var users []people.User
	for _, uc := range f.Users {
		u := people.User{Name: uc.Name, SSHPrincipals: uc.SSHPrincipals}
		for _, l := range uc.Links {
			u.Links = append(u.Links, people.Link{IdentityProvider: l.IdentityProvider, Subject: l.Subject, Email: l.Email})
		}
		users = append(users, u)
	}
	key, err := readPseudonymKey(f.PseudonymKeyFile)
	if err != nil {
		return nil, err
	}
	id.people, err = people.New(users, dirIDPs, key)
	if err != nil {
		return fail("users: %v", err)
	}
	if len(users) == 0 {
		logger.Warn("identity_providers or entra_people are configured but no users are linked: every request for a person will be refused")
	}
	return id, nil
}

// checkRules validates the policies for people against clients, users and
// backends.
func (id *idjagParts) checkRules(e *policy.Engine, backends map[string]backend.Backend) error {
	for _, r := range e.Rules() {
		if po, ok := backends[r.Backend].(backend.PeopleOnly); ok && po.PeopleOnly() && !r.IsPerson() {
			return fmt.Errorf("config: policy %q: backend %q issues tokens for people only", r.Name, r.Backend)
		}
		if r.IsPerson() && backend.UsesSubjectToken(backends[r.Backend]) {
			// The on-behalf-of backend exchanges the person's own Entra
			// token: only for that tenant's entra_people entry, and only for
			// the application whose tokens they are.
			iss, app := backends[r.Backend].(backend.SubjectTokenUser).OBOTarget()
			name := r.IdentityProvider
			if id.entraIssuer[name] == "" {
				return fmt.Errorf("config: policy %q: backend %q acts on behalf of people signed in with Entra; its identity_provider must be an entra_people entry", r.Name, r.Backend)
			}
			if id.entraIssuer[name] != iss || id.entraAppID[name] != app {
				return fmt.Errorf("config: policy %q: backend %q's authority, tenant_id and client_id must be those of entra_people %q (its tenant and app_id)", r.Name, r.Backend, name)
			}
		}
		if !r.IsPerson() {
			// Params only for people (e.g. a person's service account)
			// must not end up on a policy for agents.
			if po, ok := backends[r.Backend].(interface{ PeopleOnlyParams() []string }); ok {
				for _, k := range po.PeopleOnlyParams() {
					if _, set := r.Params[k]; set {
						return fmt.Errorf("config: policy %q: params.%s is for policies for people (identity_provider) only", r.Name, k)
					}
				}
			}
			continue
		}
		for _, c := range r.Match.Clients {
			if !id.knownClient(c) {
				return fmt.Errorf("config: policy %q: client %q is not in clients", r.Name, c)
			}
		}
		for _, u := range r.Match.Users {
			if _, ok := id.people.User(u); !ok {
				return fmt.Errorf("config: policy %q: user %q is not in users", r.Name, u)
			}
		}
		// A policy may not grant (by default) a scope the identity
		// provider's list would refuse when requested.
		if idpScopes := id.idpScopes[r.IdentityProvider]; idpScopes != nil {
			for _, sc := range append(slices.Clone(r.Scopes.Allowed), r.Scopes.Default...) {
				if !slices.Contains(idpScopes, sc) {
					return fmt.Errorf("config: policy %q: scope %q is not in identity provider %q's scopes", r.Name, sc, r.IdentityProvider)
				}
			}
		}
		b := backends[r.Backend]
		if !backend.SupportsPeople(b) {
			hint := ""
			if _, ok := b.(*jwtbackend.Backend); ok {
				hint = " (a jwt backend with subject: original cannot tell users from agents)"
			}
			return fmt.Errorf("config: policy %q: backend %q does not issue tokens for people%s", r.Name, r.Backend, hint)
		}
		if _, ok := b.(*upstream.Backend); ok && id.idpScopes[r.IdentityProvider] != nil {
			if err := upstream.ScopeWithin(r.Params, id.idpScopes[r.IdentityProvider], "identity provider "+r.IdentityProvider+"'s scopes"); err != nil {
				return fmt.Errorf("config: policy %q: %w", r.Name, err)
			}
		}
		if pp, ok := b.(interface{ PeopleParam() string }); ok && strings.TrimSpace(r.Params[pp.PeopleParam()]) == "" {
			return fmt.Errorf("config: policy %q: a policy for people on backend %q must set params.%s, so people never get the agents' default", r.Name, r.Backend, pp.PeopleParam())
		}
	}
	// checkGCPPeople compares service-account params textually; that is
	// sound only because each backend's CheckPolicy (run later in Build)
	// refuses any account not in the one canonical, lower-case form.
	return id.checkGCPPeople(e, backends)
}

// gcpPeople is what checkGCPPeople needs of a gcp backend.
type gcpPeople interface {
	Pool() string
	SharesPoolWithAgents() bool
	DefaultServiceAccount() string
	AgentServiceAccount(params map[string]string) string
	PersonServiceAccount(params map[string]string) string
	CheckPersonSubject(idp, user string) error
}

// checkGCPPeople keeps agents and people apart on Google Cloud: a workload
// identity pool serves one kind unless every backend on it opts in with
// shared_with_agents, no policy for people impersonates a service account
// agents use, and every person a policy can admit has a subject that fits
// google.subject (checked here, before any ID-JAG is consumed).
func (id *idjagParts) checkGCPPeople(e *policy.Engine, backends map[string]backend.Backend) error {
	type poolUse struct {
		agents, people bool
		backends       map[string]bool
	}
	pools := map[string]*poolUse{}
	agentSAs := map[string]string{} // lower-case service account -> where agents use it
	for name, b := range backends {
		if g, ok := b.(gcpPeople); ok {
			if sa := g.DefaultServiceAccount(); sa != "" {
				agentSAs[strings.ToLower(sa)] = "the service_account of backend " + name
			}
		}
	}
	for _, r := range e.Rules() {
		g, ok := backends[r.Backend].(gcpPeople)
		if !ok {
			continue
		}
		u := pools[g.Pool()]
		if u == nil {
			u = &poolUse{backends: map[string]bool{}}
			pools[g.Pool()] = u
		}
		u.backends[r.Backend] = true
		if r.IsPerson() {
			u.people = true
		} else {
			u.agents = true
			if sa := g.AgentServiceAccount(r.Params); sa != "" {
				agentSAs[strings.ToLower(sa)] = "the service account of policy " + r.Name
			}
		}
	}
	for pool, u := range pools {
		if !u.agents || !u.people {
			continue
		}
		for name := range u.backends {
			if !backends[name].(gcpPeople).SharesPoolWithAgents() {
				return fmt.Errorf("config: workload identity pool %s serves policies for agents and for people (backend %q); give people their own pool, or set shared_with_agents: true on every gcp backend of the pool after hardening it (see the gcp backend's docs)", pool, name)
			}
		}
	}
	for _, r := range e.Rules() {
		g, ok := backends[r.Backend].(gcpPeople)
		if !ok || !r.IsPerson() {
			continue
		}
		if sa := g.PersonServiceAccount(r.Params); sa != "" {
			if where, dup := agentSAs[strings.ToLower(sa)]; dup {
				return fmt.Errorf("config: policy %q: gcp_person_service_account %s is %s; people need a service account of their own", r.Name, sa, where)
			}
		}
		users := r.Match.Users
		if r.Match.AllUsers {
			users = nil
			for n := range id.people.Names() {
				if u, _ := id.people.User(n); u != nil && slices.ContainsFunc(u.Links, func(l people.Link) bool { return l.IdentityProvider == r.IdentityProvider }) {
					users = append(users, n)
				}
			}
		}
		for _, user := range users {
			if err := g.CheckPersonSubject(r.IdentityProvider, user); err != nil {
				return fmt.Errorf("config: policy %q: user %q: %w", r.Name, user, err)
			}
		}
	}
	return nil
}

// normIssuer compares issuer-like URLs loosely (case of scheme and host,
// a trailing slash), for the "used twice" checks only.
func normIssuer(s string) string {
	s = strings.TrimSuffix(s, "/")
	if i := strings.Index(s, "://"); i > 0 {
		rest := s[i+3:]
		host, path, _ := strings.Cut(rest, "/")
		s = strings.ToLower(s[:i]) + "://" + strings.ToLower(host)
		if path != "" {
			s += "/" + path
		}
	}
	return s
}

// allows reports whether identity provider idp is still configured with
// issuer and accepts client (for re-checks of issued tokens).
func (id *idjagParts) allows(idp, issuer, tenant, client string) bool {
	iss, ok := id.idpIssuer[idp]
	if !ok || iss != issuer || id.idpTenant[idp] != tenant || !id.knownClient(client) {
		return false
	}
	cs := id.idpClients[idp]
	return cs == nil || slices.Contains(cs, client)
}

// knownClient reports whether c is a registered client or, with cimd, a
// client_id URL that metadata-document clients may use.
func (id *idjagParts) knownClient(c string) bool {
	return id.clientIDs[c] || id.cimdX.IsClient(c)
}

// cimdSettings turns the cimd section into go/cimd settings: private_key_jwt
// only (an ID-JAG needs an authenticated client), the jwt-bearer grant, and
// this server's issuer as the only assertion audience.
func cimdSettings(f *File, trusted []string) (*cimd.Settings, error) {
	if f.CIMD.RateLimit.PerSecond < 0 || f.CIMD.RateLimit.Burst < 0 {
		return nil, errors.New("rate_limit must not be negative")
	}
	c := f.CIMD
	if len(c.AllowedHosts) == 0 {
		return nil, errors.New("allowed_hosts is required: list the hosts whose client_id URLs you accept")
	}
	issuerHost := ""
	if u, err := url.Parse(f.Issuer); err == nil {
		issuerHost = strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	}
	for _, h := range c.AllowedHosts {
		if rest, ok := strings.CutPrefix(h, "*."); ok && !strings.Contains(rest, ".") {
			return nil, fmt.Errorf("allowed_hosts %q: a wildcard needs a domain of at least two labels (*.example.com)", h)
		}
		hn := strings.Trim(strings.TrimSuffix(strings.ToLower(h), "."), "[]")
		if issuerHost != "" && (hn == issuerHost ||
			strings.HasPrefix(h, "*.") && strings.HasSuffix(issuerHost, strings.ToLower(h[1:]))) {
			return nil, fmt.Errorf("allowed_hosts %q covers this server's own host", h)
		}
	}
	if c.AllowLoopback && !f.InsecureDev {
		return nil, errors.New("allow_loopback needs insecure_dev")
	}
	s := cimd.DefaultSettings(f.Issuer)
	s.TrustedIdentifiers = trusted
	s.AllowedHosts = c.AllowedHosts
	s.AllowQuery = c.AllowQuery
	s.AllowLoopback = c.AllowLoopback
	s.AuthMethods = []string{cimd.AuthPrivateKeyJWT}
	s.GrantTypes = []string{cimd.JWTBearer}
	if c.MaxDocumentBytes != 0 {
		s.MaxDocumentBytes = c.MaxDocumentBytes
	}
	if c.FetchTimeout != 0 {
		s.FetchTimeout = c.FetchTimeout
	}
	if c.MinCacheTTL != 0 {
		s.MinCacheTTL = c.MinCacheTTL
	}
	if c.MaxCacheTTL != 0 {
		s.MaxCacheTTL = c.MaxCacheTTL
	}
	s.ClockSkew = f.ClockSkew
	if s.ClockSkew == 0 {
		s.ClockSkew = wag.DefaultClockSkew
	}
	if f.IDJAG.MaxClientAssertionLifetime != 0 {
		s.MaxAssertionLifetime = f.IDJAG.MaxClientAssertionLifetime
	}
	if err := s.Validate(); err != nil {
		return nil, err
	}
	return &s, nil
}

// newHostLimiter limits fetches of client documents and key sets per host
// (default 5/s, burst 20) and in total (10x that).
func newHostLimiter(rl RateLimit) func(string) bool {
	per, burst := rate.Limit(rl.PerSecond), rl.Burst
	if per == 0 {
		per = 5
	}
	if burst == 0 {
		burst = 20
	}
	global := rate.NewLimiter(per*10, burst*10)
	var mu sync.Mutex
	hosts := map[string]*rate.Limiter{}
	return func(host string) bool {
		mu.Lock()
		l := hosts[host]
		if l == nil {
			if len(hosts) >= 10_000 {
				hosts = map[string]*rate.Limiter{} // bound the map; limits restart
			}
			l = rate.NewLimiter(per, burst)
			hosts[host] = l
		}
		mu.Unlock()
		return global.Allow() && l.Allow()
	}
}

// fetchLimited is returned for a fetch over the rate limit. It is a timeout
// net.Error, so go/cimd treats it as transient (client_metadata_unavailable,
// 503, retry later) rather than as a bad document.
type fetchLimited struct{}

func (fetchLimited) Error() string   { return "cimd: too many fetches for this host; retry later" }
func (fetchLimited) Timeout() bool   { return true }
func (fetchLimited) Temporary() bool { return true }

var errFetchLimited net.Error = fetchLimited{}

type limitedTransport struct {
	next  http.RoundTripper
	limit func(host string) bool
}

func (t limitedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if !t.limit(strings.ToLower(r.URL.Hostname())) {
		return nil, errFetchLimited
	}
	return t.next.RoundTrip(r)
}

// limitedClient wraps an SSRF-safe client's transport with the fetch limit.
func limitedClient(c *http.Client, limit func(string) bool) *http.Client {
	cc := *c
	cc.Transport = limitedTransport{next: c.Transport, limit: limit}
	return &cc
}

// claudeIssuerPath is the path of a Claude organization's issuer of ID-JAGs.
var claudeIssuerPath = regexp.MustCompile(`^/issuers/[A-Za-z0-9_-]+$`)

// isClaudeIssuer reports whether issuer is a Claude organization's issuer:
// https://identity.anthropic.com/issuers/<id>, or (insecure_dev, for tests
// with a stand-in) the same path on an http loopback host.
func isClaudeIssuer(issuer string, insecureDev bool) bool {
	u, err := url.Parse(issuer)
	if err != nil || u.RawQuery != "" || u.Fragment != "" || u.User != nil || !claudeIssuerPath.MatchString(u.Path) || u.RawPath != "" {
		return false
	}
	if u.Scheme == "https" && u.Host == "identity.anthropic.com" {
		return true
	}
	h := u.Hostname()
	return insecureDev && u.Scheme == "http" && (h == "127.0.0.1" || h == "::1" || h == "localhost")
}
