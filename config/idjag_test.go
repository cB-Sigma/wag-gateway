package config

import "testing"

func TestIdentityProviderAllows(t *testing.T) {
	id := &idjagParts{
		idpIssuer:  map[string]string{"corp": "https://idp.example.com", "multi": "https://shared.example.com"},
		idpTenant:  map[string]string{"corp": "", "multi": "t1"},
		idpClients: map[string][]string{"corp": nil, "multi": {"app"}},
		clientIDs:  map[string]bool{"app": true, "other": true},
	}
	for _, tc := range []struct {
		idp, iss, tenant, client string
		want                     bool
	}{
		{"corp", "https://idp.example.com", "", "app", true},
		{"corp", "https://idp.example.com", "", "other", true},
		{"corp", "https://idp.example.com", "t1", "app", false},     // a tenant on a single-tenant provider
		{"corp", "https://elsewhere.example.com", "", "app", false}, // issuer changed
		{"corp", "https://idp.example.com", "", "removed", false},   // client no longer configured
		{"multi", "https://shared.example.com", "t1", "app", true},
		{"multi", "https://shared.example.com", "t2", "app", false},   // tenant changed
		{"multi", "https://shared.example.com", "t1", "other", false}, // not in the provider's clients
		{"gone", "https://idp.example.com", "", "app", false},
	} {
		if got := id.allows(tc.idp, tc.iss, tc.tenant, tc.client); got != tc.want {
			t.Errorf("allows(%+v) = %v", tc, got)
		}
	}
}
