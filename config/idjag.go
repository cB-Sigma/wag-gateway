package config

import (
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/cB-Sigma/wag-gateway/backend"
	jwtbackend "github.com/cB-Sigma/wag-gateway/backend/jwt"
	"github.com/cB-Sigma/wag-gateway/people"
	"github.com/cB-Sigma/wag-gateway/policy"
	"github.com/cB-Sigma/wag-gateway/server"
	"github.com/cB-Sigma/wag-gateway/wag"
)

// idjagParts is the ID-JAG half of the gateway; all nil without
// identity_providers.
type idjagParts struct {
	verifier        *wag.IDJAGValidator
	clients         *server.Clients
	people          *people.Directory
	defaultResource map[string]string
	idpNames        map[string]bool
	clientIDs       map[string]bool
	keySources      []wag.Registration // for warming remote keys at startup
}

func buildIDJAG(f *File, cache wag.ReplayCache, wagRegs map[string]bool, logger *slog.Logger) (*idjagParts, error) {
	id := &idjagParts{idpNames: map[string]bool{}, clientIDs: map[string]bool{}, defaultResource: map[string]string{}}
	fail := func(format string, a ...any) (*idjagParts, error) {
		return nil, fmt.Errorf("config: "+format, a...)
	}
	if len(f.IdentityProviders) == 0 {
		switch {
		case len(f.Clients) > 0 || len(f.Users) > 0:
			return fail("clients and users are for ID-JAGs; configure identity_providers too")
		}
		for _, p := range f.Policies {
			if p.IdentityProvider != "" {
				return fail("policy %q names identity_provider %q, but no identity_providers are configured", p.Name, p.IdentityProvider)
			}
		}
		return id, nil
	}
	if len(f.Clients) == 0 {
		return fail("identity_providers need clients: an ID-JAG is presented by an authenticated client")
	}

	// Clients.
	audiences := []string{f.Issuer}
	if f.AcceptTokenEndpointAudience {
		audiences = append(audiences, strings.TrimSuffix(f.Issuer, "/")+f.TokenPath)
	}
	var clients []*server.Client
	for _, cc := range f.Clients {
		if cc.ClientID == "" || id.clientIDs[cc.ClientID] || strings.TrimSpace(cc.ClientID) != cc.ClientID || len(cc.ClientID) > 255 {
			return fail("client ids must be unique, non-empty, at most 255 characters and without surrounding spaces (%q)", cc.ClientID)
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
	id.clients, err = server.NewClients(clients, wag.ClientAssertionOptions{
		Audiences: audiences, MaxLifetime: f.IDJAG.MaxClientAssertionLifetime, ClockSkew: f.ClockSkew, Replay: cache,
	})
	if err != nil {
		return fail("%v", err)
	}

	// Resources governed for people: those of the policies for people.
	var resources []string
	for _, p := range f.Policies {
		if p.IdentityProvider == "" {
			continue
		}
		for _, r := range p.Resources {
			if !slices.Contains(resources, r) {
				resources = append(resources, r)
			}
		}
	}
	if len(resources) == 0 {
		return fail("identity_providers are configured but no policy for people (identity_provider) lists resources")
	}

	// Identity providers.
	var regs []wag.IDJAGRegistration
	dirIDPs := map[string]people.IdentityProvider{}
	for _, ic := range f.IdentityProviders {
		if !validName(ic.Name) || wagRegs[ic.Name] || id.idpNames[ic.Name] {
			return fail("identity provider name %q: use letters, digits, '.', '_' or '-', unique across issuers and identity_providers", ic.Name)
		}
		id.idpNames[ic.Name] = true
		src, err := keySource(ic.Issuer, ic.Keys, f.InsecureDev)
		if err != nil {
			return fail("identity provider %q: %v", ic.Name, err)
		}
		id.keySources = append(id.keySources, wag.Registration{Name: ic.Name, Keys: src})
		for _, c := range ic.Clients {
			if !id.clientIDs[c] {
				return fail("identity provider %q: client %q is not in clients", ic.Name, c)
			}
		}
		pol := wag.IDJAGPolicy{Subjects: ic.Subjects, Claims: ic.Claims}
		if ic.Clients != nil {
			pol.Clients = ic.Clients
		}
		if ic.SubPrefix != "" {
			pol.SubjectPrefix = &ic.SubPrefix
		}
		if ic.Scopes != nil {
			for _, sc := range ic.Scopes {
				if p, err := wag.ParseScope(sc); err != nil || len(p) != 1 {
					return fail("identity provider %q: invalid scope %q", ic.Name, sc)
				}
			}
			pol.Scopes = ic.Scopes
		}
		if ic.DefaultScope != "" {
			pol.DefaultScope = &ic.DefaultScope
		}
		if ic.DefaultResource != "" {
			if !slices.Contains(resources, ic.DefaultResource) {
				return fail("identity provider %q: default_resource must be a resource of a policy for people", ic.Name)
			}
			id.defaultResource[ic.Name] = ic.DefaultResource
		}
		regs = append(regs, wag.IDJAGRegistration{
			Name: ic.Name, Issuer: ic.Issuer, Keys: src, Algorithms: ic.Algorithms, MultiTenant: ic.MultiTenant,
			Tenant: ic.Tenant, AudTenants: ic.AudTenants, MaxAssertionLifetime: ic.MaxAssertionLifetime,
			TrustEmail: ic.TrustEmail, Policy: pol,
		})
		dirIDPs[ic.Name] = people.IdentityProvider{TrustEmail: ic.TrustEmail}
	}
	id.verifier, err = wag.NewIDJAG(regs, wag.IDJAGOptions{
		Issuer: f.Issuer, Resources: resources, RequireResource: f.IDJAG.RequireResource,
		MaxAssertionLifetime: f.IDJAG.MaxAssertionLifetime, ClockSkew: f.ClockSkew, Replay: cache,
		InsecureAllowHTTPIssuers: f.InsecureDev,
	})
	if err != nil {
		return fail("identity_providers: %v", err)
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
	id.people, err = people.New(users, dirIDPs)
	if err != nil {
		return fail("users: %v", err)
	}
	if len(users) == 0 {
		logger.Warn("identity_providers are configured but no users are linked: every ID-JAG will be refused")
	}
	return id, nil
}

// checkRules validates the policies for people against clients, users and
// backends.
func (id *idjagParts) checkRules(e *policy.Engine, backends map[string]backend.Backend) error {
	for _, r := range e.Rules() {
		if !r.IsPerson() {
			continue
		}
		for _, c := range r.Match.Clients {
			if !id.clientIDs[c] {
				return fmt.Errorf("config: policy %q: client %q is not in clients", r.Name, c)
			}
		}
		for _, u := range r.Match.Users {
			if _, ok := id.people.User(u); !ok {
				return fmt.Errorf("config: policy %q: user %q is not in users", r.Name, u)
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
	}
	return nil
}
