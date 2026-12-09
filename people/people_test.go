package people

import (
	"strings"
	"testing"

	"github.com/cB-Sigma/wag-gateway/wag"
)

func TestResolve(t *testing.T) {
	d, err := New([]User{
		{Name: "alice", Links: []Link{{IdentityProvider: "corp", Subject: "00u1"}}},
		{Name: "bob", Links: []Link{{IdentityProvider: "corp", Email: "Bob@Example.com"}}},
		{Name: "kate", Links: []Link{{IdentityProvider: "corp", Email: "kate@example.com"}}},
	}, map[string]IdentityProvider{"corp": {TrustEmail: true}, "other": {}})
	if err != nil {
		t.Fatal(err)
	}
	email := func(s string) *string { return &s }
	for _, tc := range []struct {
		r    wag.IDJAGResult
		want string
	}{
		{wag.IDJAGResult{Registration: "corp", User: wag.IDJAGUser{Subject: "00u1"}}, "alice"},
		{wag.IDJAGResult{Registration: "other", User: wag.IDJAGUser{Subject: "00u1"}}, ""},
		{wag.IDJAGResult{Registration: "corp", User: wag.IDJAGUser{Subject: "x"}, Email: email("bob@example.com"), EmailVerified: true}, "bob"},
		{wag.IDJAGResult{Registration: "corp", User: wag.IDJAGUser{Subject: "x"}, Email: email("bob@example.com")}, ""},
		{wag.IDJAGResult{Registration: "other", User: wag.IDJAGUser{Subject: "x"}, Email: email("bob@example.com"), EmailVerified: true}, ""},
		// KELVIN SIGN folds to "k" under Unicode rules; it must not match.
		{wag.IDJAGResult{Registration: "corp", User: wag.IDJAGUser{Subject: "x"}, Email: email("\u212aate@example.com"), EmailVerified: true}, ""},
		{wag.IDJAGResult{Registration: "corp", User: wag.IDJAGUser{Subject: "x"}, Email: email("kate@example.com"), EmailVerified: true}, "kate"},
		{wag.IDJAGResult{Registration: "corp", User: wag.IDJAGUser{Subject: "x"}, Email: email("bob@example.com@x"), EmailVerified: true}, ""},
	} {
		u, err := d.Resolve(&tc.r)
		got := ""
		if err == nil {
			got = u.Name
		}
		if got != tc.want {
			t.Errorf("%+v: got %q, want %q", tc.r, got, tc.want)
		}
	}
	if u, _ := d.User("alice"); len(u.SSHPrincipals) != 1 || u.SSHPrincipals[0] != "alice" {
		t.Fatalf("default principals %v", u.SSHPrincipals)
	}
}

func TestNewRefuses(t *testing.T) {
	idps := map[string]IdentityProvider{"corp": {TrustEmail: true}, "plain": {}}
	for name, tc := range map[string]struct {
		users []User
		want  string
	}{
		"bad name":          {[]User{{Name: "Alice", Links: []Link{{IdentityProvider: "corp", Subject: "a"}}}}, "names are"},
		"colon in name":     {[]User{{Name: "a:b", Links: []Link{{IdentityProvider: "corp", Subject: "a"}}}}, "names are"},
		"duplicate subject": {[]User{{Name: "a", Links: []Link{{IdentityProvider: "corp", Subject: "s"}}}, {Name: "b", Links: []Link{{IdentityProvider: "corp", Subject: "s"}}}}, "both claim"},
		"duplicate email":   {[]User{{Name: "a", Links: []Link{{IdentityProvider: "corp", Email: "x@y"}}}, {Name: "b", Links: []Link{{IdentityProvider: "corp", Email: "X@Y"}}}}, "both claim"},
		"email untrusted":   {[]User{{Name: "a", Links: []Link{{IdentityProvider: "plain", Email: "x@y"}}}}, "trust_email"},
		"unknown idp":       {[]User{{Name: "a", Links: []Link{{IdentityProvider: "nope", Subject: "s"}}}}, "unknown identity provider"},
		"both":              {[]User{{Name: "a", Links: []Link{{IdentityProvider: "corp", Subject: "s", Email: "x@y"}}}}, "not both"},
		"non-ASCII email":   {[]User{{Name: "a", Links: []Link{{IdentityProvider: "corp", Email: "\u212aate@y"}}}}, "plain ASCII"},
		"reserved gateway":  {[]User{{Name: "gateway", Links: []Link{{IdentityProvider: "corp", Subject: "s"}}}}, "reserved"},
		"no links":          {[]User{{Name: "a"}}, "no links"},
		"comma principal":   {[]User{{Name: "a", Links: []Link{{IdentityProvider: "corp", Subject: "s"}}, SSHPrincipals: []string{"a,root"}}}, "comma"},
		"twice":             {[]User{{Name: "a", Links: []Link{{IdentityProvider: "corp", Subject: "s"}}}, {Name: "a", Links: []Link{{IdentityProvider: "corp", Subject: "t"}}}}, "twice"},
	} {
		if _, err := New(tc.users, idps); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v; want %q", name, err, tc.want)
		}
	}
}

func TestLinked(t *testing.T) {
	d, err := New([]User{
		{Name: "alice", Links: []Link{{IdentityProvider: "corp", Subject: "00u1"}, {IdentityProvider: "corp", Email: "alice@x.com"}}},
		{Name: "ops", Links: []Link{{IdentityProvider: "corp", Email: "a@corp.com"}}},
	}, map[string]IdentityProvider{"corp": {TrustEmail: true}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		sub, email, user string
		want             bool
	}{
		{"00u1", "", "alice", true},
		{"00u-gone", "", "alice", false},                             // a subject link that no longer exists
		{"00u1", "", "ops", false},                                   // subject linked to someone else
		{"S-a", EmailLinkID("corp", "A@corp.com"), "ops", true},      // the email link used
		{"S-b", EmailLinkID("corp", "b@corp.com"), "ops", false},     // an email link that was removed
		{"00u1", EmailLinkID("corp", "alice@x.com"), "alice", false}, // now linked by subject: re-issue
		{"S-x", EmailLinkID("corp", "alice@x.com"), "ops", false},    // the email belongs to someone else
		{"S-y", EmailLinkID("other", "a@corp.com"), "ops", false},    // the same email at another provider
		{"S-z", "a@corp.com", "ops", false},                          // a raw address is not a link id
	} {
		if got := d.Linked("corp", tc.sub, tc.email, tc.user); got != tc.want {
			t.Errorf("Linked(%q, %q, %q) = %v", tc.sub, tc.email, tc.user, got)
		}
	}
}
