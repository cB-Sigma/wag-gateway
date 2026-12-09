package config

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/cB-Sigma/wag-gateway/entrapeople"
	"github.com/cB-Sigma/wag-gateway/people"
	"github.com/cB-Sigma/wag-gateway/wag"
	"github.com/cB-Sigma/wag-gateway/wag/keys"
)

func entraAuthority(ec EntraPeople) string {
	if ec.Authority == "" {
		return entrapeople.DefaultAuthority
	}
	return strings.TrimSuffix(ec.Authority, "/")
}

// buildEntra checks entra_people and builds their verifier. Each entry is an
// identity provider for users' links and policies for people.
func (id *idjagParts) buildEntra(f *File, wagRegs map[string]bool, dirIDPs map[string]people.IdentityProvider, skew time.Duration) error {
	id.entraIssuer, id.entraAppID = map[string]string{}, map[string]string{}
	if len(f.EntraPeople) == 0 {
		if f.EntraClientRateLimit != (RateLimit{}) {
			return fmt.Errorf("config: entra_client_rate_limit is for entra_people")
		}
		return nil
	}
	if f.EntraClientRateLimit.PerSecond < 0 || f.EntraClientRateLimit.Burst < 0 {
		return fmt.Errorf("config: entra_client_rate_limit must not be negative")
	}
	fail := func(format string, a ...any) error { return fmt.Errorf("config: "+format, a...) }
	var tenants []*entrapeople.Tenant
	for _, ec := range f.EntraPeople {
		if !validName(ec.Name) || wagRegs[ec.Name] || id.idpNames[ec.Name] {
			return fail("entra_people name %q: use letters, digits, '.', '_' or '-', unique across issuers, identity_providers and entra_people", ec.Name)
		}
		tid, app := strings.ToLower(ec.TenantID), strings.ToLower(ec.AppID)
		if !entrapeople.IsGUID(tid) || tid == entrapeople.ConsumerTenant {
			return fail("entra_people %q: tenant_id must be your organization's tenant id (a GUID; not common, organizations or consumers)", ec.Name)
		}
		if !entrapeople.IsGUID(app) {
			return fail("entra_people %q: app_id must be the gateway's Entra application (client) id, a GUID", ec.Name)
		}
		authority := entraAuthority(ec)
		u, err := url.Parse(authority)
		loopback := f.InsecureDev && u != nil && u.Scheme == "http" && slices.Contains([]string{"localhost", "127.0.0.1", "::1"}, u.Hostname())
		if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Trim(u.Path, "/") != "" ||
			(u.Scheme != "https" && !loopback) {
			return fail("entra_people %q: authority must be an https URL without a path (http only on localhost with insecure_dev)", ec.Name)
		}
		issuer := entrapeople.IssuerFor(authority, tid)
		var src keys.Source
		if k := ec.Keys; !k.Discovery && k.JWKSURI == "" && k.JWKSFile == "" && k.JWKS.Kind == 0 {
			// Default: the tenant's v2.0 OpenID Connect metadata (Entra
			// publishes no RFC 8414 document).
			src, err = keys.NewRemote(keys.RemoteOptions{Issuer: issuer, Discovery: true, DiscoveryKind: "openid",
				RefreshInterval: k.RefreshInterval, MinRefetchInterval: k.MinRefetchInterval, MaxStale: k.MaxStale,
				AllowLoopbackHTTP: f.InsecureDev})
		} else {
			src, err = keySourceLoopback(issuer, k, f.InsecureDev)
		}
		if err != nil {
			return fail("entra_people %q: %v", ec.Name, err)
		}
		id.keySources = append(id.keySources, wag.Registration{Name: ec.Name, Keys: src})
		if len(ec.Clients) == 0 {
			return fail("entra_people %q: clients must bind each calling Entra application (azp) to a client", ec.Name)
		}
		clients := map[string]entrapeople.Binding{}
		var clientIDs []string
		for _, c := range ec.Clients {
			azp := strings.ToLower(c.Azp)
			switch {
			case !entrapeople.IsGUID(azp) || azp == app:
				return fail("entra_people %q: azp %q must be a calling application's client id (a GUID), not app_id", ec.Name, c.Azp)
			case clients[azp].ClientID != "":
				return fail("entra_people %q: azp %s is listed twice", ec.Name, azp)
			case !id.clientIDs[c.ClientID]:
				return fail("entra_people %q: client %q is not in clients (metadata-document clients can't be used)", ec.Name, c.ClientID)
			}
			minACR := 1
			if c.MinAzpACR != nil {
				minACR = *c.MinAzpACR
			}
			if minACR < 0 || minACR > 2 {
				return fail("entra_people %q: azp %s: min_azpacr must be 0, 1 or 2", ec.Name, azp)
			}
			clients[azp] = entrapeople.Binding{ClientID: c.ClientID, MinAzpACR: minACR}
			if !slices.Contains(clientIDs, c.ClientID) {
				clientIDs = append(clientIDs, c.ClientID)
			}
		}
		for _, sc := range ec.Scopes {
			if p, err := wag.ParseScope(sc); err != nil || len(p) != 1 {
				return fail("entra_people %q: invalid scope %q", ec.Name, sc)
			}
		}
		if ec.RateLimit.PerSecond < 0 || ec.RateLimit.Burst < 0 {
			return fail("entra_people %q: rate_limit must not be negative", ec.Name)
		}
		per, burst := ec.RateLimit.PerSecond, ec.RateLimit.Burst
		if per == 0 {
			per = 1
		}
		if burst == 0 {
			burst = 10
		}
		tenants = append(tenants, &entrapeople.Tenant{Name: ec.Name, TenantID: tid, Issuer: issuer, AppID: app, Keys: src,
			Clients: clients, RequiredScopes: ec.Scopes, TrustEmail: ec.TrustEmail, AllowGuests: ec.AllowGuests, RatePerSecond: per, RateBurst: burst})
		id.idpNames[ec.Name] = true
		id.idpIssuer[ec.Name], id.idpTenant[ec.Name], id.idpClients[ec.Name] = issuer, tid, clientIDs
		id.entraIssuer[ec.Name], id.entraAppID[ec.Name] = issuer, app
		dirIDPs[ec.Name] = people.IdentityProvider{TrustEmail: ec.TrustEmail}
	}
	v, err := entrapeople.New(tenants, entrapeople.Options{ClockSkew: skew})
	if err != nil {
		return fail("entra_people: %v", err)
	}
	id.entra = v
	return nil
}
