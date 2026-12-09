package config

import (
	"testing"
	"time"
)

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

func TestCIMDSettings(t *testing.T) {
	base := func() *File {
		return &File{Issuer: "https://as.example.com", CIMD: CIMDSettings{Enabled: true, AllowedHosts: []string{"agents.example.com"}}}
	}
	if _, err := cimdSettings(base(), nil); err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(*File){
		"no hosts":              func(f *File) { f.CIMD.AllowedHosts = nil },
		"loopback without dev":  func(f *File) { f.CIMD.AllowLoopback = true },
		"bad host":              func(f *File) { f.CIMD.AllowedHosts = []string{"https://x"} },
		"long fetch":            func(f *File) { f.CIMD.FetchTimeout = time.Hour },
		"min cache over max":    func(f *File) { f.CIMD.MinCacheTTL, f.CIMD.MaxCacheTTL = time.Hour, time.Minute },
		"document size too big": func(f *File) { f.CIMD.MaxDocumentBytes = 1 << 30 },
	} {
		f := base()
		mod(f)
		if _, err := cimdSettings(f, nil); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	s, _ := cimdSettings(base(), []string{"https://docs.example.com/mcp"})
	if len(s.AuthMethods) != 1 || s.AuthMethods[0] != "private_key_jwt" {
		t.Fatalf("auth methods %v", s.AuthMethods)
	}
	id := &idjagParts{clientIDs: map[string]bool{"app": true}, cimd: s}
	for c, want := range map[string]bool{
		"app": true, "https://agents.example.com/agent.json": true, "https://evil.example.com/agent.json": false,
		"https://docs.example.com/mcp": false, "http://agents.example.com/agent.json": false,
	} {
		if id.knownClient(c) != want {
			t.Errorf("knownClient(%s) = %v", c, !want)
		}
	}
}
