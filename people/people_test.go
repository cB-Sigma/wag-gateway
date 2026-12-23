package people

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/cB-Sigma/oauth-wag/go/idjag"
)

func TestResolve(t *testing.T) {
	d, err := New([]User{
		{Name: "alice", Links: []Link{{IdentityProvider: "corp", Subject: "00u1"}}},
		{Name: "bob", Links: []Link{{IdentityProvider: "corp", Email: "Bob@Example.com"}}},
		{Name: "kate", Links: []Link{{IdentityProvider: "corp", Email: "kate@example.com"}}},
	}, map[string]IdentityProvider{"corp": {TrustEmail: true}, "other": {}}, testKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		r    idjag.Result
		want string
	}{
		{idjag.Result{Registration: "corp", User: idjag.User{Subject: "00u1"}}, "alice"},
		{idjag.Result{Registration: "other", User: idjag.User{Subject: "00u1"}}, ""},
		{idjag.Result{Registration: "corp", User: idjag.User{Subject: "x"}, Email: "bob@example.com", EmailVerified: true}, "bob"},
		{idjag.Result{Registration: "corp", User: idjag.User{Subject: "x"}, Email: "bob@example.com"}, ""},
		{idjag.Result{Registration: "other", User: idjag.User{Subject: "x"}, Email: "bob@example.com", EmailVerified: true}, ""},
		// KELVIN SIGN folds to "k" under Unicode rules; it must not match.
		{idjag.Result{Registration: "corp", User: idjag.User{Subject: "x"}, Email: "\u212aate@example.com", EmailVerified: true}, ""},
		{idjag.Result{Registration: "corp", User: idjag.User{Subject: "x"}, Email: "kate@example.com", EmailVerified: true}, "kate"},
		{idjag.Result{Registration: "corp", User: idjag.User{Subject: "x"}, Email: "bob@example.com@x", EmailVerified: true}, ""},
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
		if _, err := New(tc.users, idps, testKey); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v; want %q", name, err, tc.want)
		}
	}
}

func TestLinked(t *testing.T) {
	d, err := New([]User{
		{Name: "alice", Links: []Link{{IdentityProvider: "corp", Subject: "00u1"}, {IdentityProvider: "corp", Email: "alice@x.com"}}},
		{Name: "ops", Links: []Link{{IdentityProvider: "corp", Email: "a@corp.com"}}},
	}, map[string]IdentityProvider{"corp": {TrustEmail: true}}, testKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		sub, email, user string
		want             bool
	}{
		{"00u1", "", "alice", true},
		{"00u-gone", "", "alice", false},                               // a subject link that no longer exists
		{"00u1", "", "ops", false},                                     // subject linked to someone else
		{"S-a", d.EmailLinkID("corp", "A@corp.com"), "ops", true},      // the email link used
		{"S-b", d.EmailLinkID("corp", "b@corp.com"), "ops", false},     // an email link that was removed
		{"00u1", d.EmailLinkID("corp", "alice@x.com"), "alice", false}, // now linked by subject: re-issue
		{"S-x", d.EmailLinkID("corp", "alice@x.com"), "ops", false},    // the email belongs to someone else
		{"S-y", d.EmailLinkID("other", "a@corp.com"), "ops", false},    // the same email at another provider
		{"S-z", "a@corp.com", "ops", false},                            // a raw address is not a link id
	} {
		if got := d.Linked("corp", tc.sub, tc.email, tc.user); got != tc.want {
			t.Errorf("Linked(%q, %q, %q) = %v", tc.sub, tc.email, tc.user, got)
		}
	}
}

var testKey = []byte("people-test-pseudonym-key-0123456789abcdef")

// Email link ids are keyed: without the key, an id can't be computed from a
// guessed address; another key gives other ids; linking by email needs a
// key of at least MinPseudonymKey bytes.
func TestEmailLinkIDKeyed(t *testing.T) {
	users := []User{{Name: "bob", Links: []Link{{IdentityProvider: "corp", Email: "bob@example.com"}}}}
	idps := map[string]IdentityProvider{"corp": {TrustEmail: true}}
	d1, err := New(users, idps, testKey)
	if err != nil {
		t.Fatal(err)
	}
	d2, err := New(users, idps, []byte("another-pseudonym-key-0123456789abcdef-xx"))
	if err != nil {
		t.Fatal(err)
	}
	id := d1.EmailLinkID("corp", "Bob@Example.com")
	unkeyed := sha256.Sum256([]byte("corp\x00bob@example.com"))
	if id == d2.EmailLinkID("corp", "bob@example.com") || id == base64.RawURLEncoding.EncodeToString(unkeyed[:]) ||
		strings.Contains(id, "example") || id != d1.EmailLinkID("corp", "bob@example.com") {
		t.Fatalf("id %q", id)
	}
	_, link, err := d1.ResolveSubject("corp", "x", "BOB@example.com", true)
	if err != nil || link != id || !d1.Linked("corp", "x", id, "bob") || d2.Linked("corp", "x", id, "bob") {
		t.Fatalf("resolve: %q %v", link, err)
	}
	if _, err := New(users, idps, nil); err == nil || !strings.Contains(err.Error(), "pseudonym_key_file is required") {
		t.Fatalf("no key: %v", err)
	}
	if _, err := New(users, idps, []byte("short")); err == nil || !strings.Contains(err.Error(), "at least") {
		t.Fatalf("short key: %v", err)
	}
	// Linking by subject needs no key.
	if _, err := New([]User{{Name: "a", Links: []Link{{IdentityProvider: "corp", Subject: "s"}}}}, idps, nil); err != nil {
		t.Fatal(err)
	}
}

// An issuer that only ever sends verified addresses (Claude-issued
// assertions carry email but no email_verified) matches email links without
// email_verified, and only where both trust_email and
// email_verified_by_issuer are set.
func TestEmailVerifiedByIssuer(t *testing.T) {
	users := []User{{Name: "alex", Links: []Link{{IdentityProvider: "claude", Email: "alex@example.com"}}},
		{Name: "bob", Links: []Link{{IdentityProvider: "okta", Email: "bob@example.com"}}}}
	d, err := New(users, map[string]IdentityProvider{"claude": {TrustEmail: true, EmailVerifiedByIssuer: true},
		"okta": {TrustEmail: true}}, testKey)
	if err != nil {
		t.Fatal(err)
	}
	claude := &idjag.Result{Registration: "claude", Email: "Alex@Example.com", Claims: map[string]json.RawMessage{}}
	claude.User.Subject = "opaque-sub"
	if u, _, err := d.ResolveLink(claude); err != nil || u.Name != "alex" {
		t.Fatalf("claude, no email_verified: %v %v", u, err)
	}
	// An issuer that says the address is unverified is believed.
	claude.Claims["email_verified"] = json.RawMessage("false")
	if _, _, err := d.ResolveLink(claude); err == nil {
		t.Fatal("email_verified: false was overridden")
	}
	if _, _, err := d.ResolveSubject("okta", "x", "bob@example.com", false); err == nil {
		t.Fatal("an unverified address matched at a provider without email_verified_by_issuer")
	}
	if _, err := New(nil, map[string]IdentityProvider{"x": {EmailVerifiedByIssuer: true}}, nil); err == nil ||
		!strings.Contains(err.Error(), "needs trust_email") {
		t.Fatalf("without trust_email: %v", err)
	}
}
