// Package people links the people named in ID-JAGs to local users.
//
// The link table is explicit: a person is a local user only if an
// administrator listed their identity provider and subject (or, for an
// identity provider whose email claims are trusted, their verified email).
// Nobody is linked by default.
package people

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/cB-Sigma/oauth-wag/go/idjag"
)

// UserNamePattern is what a local user name may look like: short, lower
// case, usable as an SSH principal or a Vault entity alias, and without ':'
// so it never collides with an agent subject ("<registration>:<sub>").
var UserNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// Link names one identity of a user at an identity provider: a subject, or
// an email address (only for identity providers with trust_email).
type Link struct {
	IdentityProvider string
	Subject          string
	Email            string
}

// User is a local user.
type User struct {
	Name  string
	Links []Link
	// SSHPrincipals are the principals of SSH certificates issued for the
	// user. Default: the user name.
	SSHPrincipals []string
}

// IdentityProvider is what the directory needs to know about one.
type IdentityProvider struct {
	TrustEmail bool
	// EmailVerifiedByIssuer: an email link matches when the assertion has
	// no email_verified claim (Claude-issued assertions name the address of
	// the person's Claude account and carry none); an explicit false is
	// still refused. Needs TrustEmail. The configuration allows it only on
	// Claude issuers.
	EmailVerifiedByIssuer bool
}

type key struct{ idp, value string }

// Directory resolves verified ID-JAGs to users.
type Directory struct {
	bySubject map[key]*User
	byEmail   map[key]*User
	byName    map[string]*User
	// byEmailLink indexes email links by EmailLinkID.
	byEmailLink  map[string]*User
	emailLinkIDP map[string]string
	// pseudonymKey keys email link ids (HMAC-SHA256).
	pseudonymKey []byte
	idps         map[string]IdentityProvider
}

// MinPseudonymKey is the shortest key accepted for email link ids.
const MinPseudonymKey = 32

// New checks and indexes the link table.
//
// pseudonymKey keys the ids of email links (see EmailLinkID). It is
// required, at least MinPseudonymKey bytes, when any user is linked by
// email, and must stay the same across restarts and on every instance.
func New(users []User, idps map[string]IdentityProvider, pseudonymKey []byte) (*Directory, error) {
	d := &Directory{bySubject: map[key]*User{}, byEmail: map[key]*User{}, byName: map[string]*User{},
		byEmailLink: map[string]*User{}, emailLinkIDP: map[string]string{}, idps: map[string]IdentityProvider{}}
	for name, idp := range idps {
		if idp.EmailVerifiedByIssuer && !idp.TrustEmail {
			return nil, fmt.Errorf("identity provider %q: email_verified_by_issuer needs trust_email", name)
		}
		d.idps[name] = idp
	}
	if len(pseudonymKey) > 0 {
		if len(pseudonymKey) < MinPseudonymKey {
			return nil, fmt.Errorf("the pseudonym key must be at least %d bytes", MinPseudonymKey)
		}
		d.pseudonymKey = slices.Clone(pseudonymKey)
	}
	for i := range users {
		u := users[i]
		if u.Name == "gateway" {
			return nil, errors.New(`user "gateway" is reserved: it is the subject of the gateway's own logins (Vault)`)
		}
		if !UserNamePattern.MatchString(u.Name) {
			return nil, fmt.Errorf("user %q: names are 1-64 of a-z 0-9 . _ - and start with a letter or digit", u.Name)
		}
		if d.byName[u.Name] != nil {
			return nil, fmt.Errorf("user %q is listed twice", u.Name)
		}
		if len(u.Links) == 0 {
			return nil, fmt.Errorf("user %q has no links", u.Name)
		}
		if len(u.SSHPrincipals) == 0 {
			u.SSHPrincipals = []string{u.Name}
		}
		for _, p := range u.SSHPrincipals {
			if p == "" || strings.ContainsAny(p, ", \t\r\n") {
				return nil, fmt.Errorf("user %q: SSH principal %q is empty or contains a comma or space", u.Name, p)
			}
		}
		up := &u
		d.byName[u.Name] = up
		for _, l := range u.Links {
			idp, ok := idps[l.IdentityProvider]
			switch {
			case !ok:
				return nil, fmt.Errorf("user %q: unknown identity provider %q", u.Name, l.IdentityProvider)
			case (l.Subject == "") == (l.Email == ""):
				return nil, fmt.Errorf("user %q: a link names a subject or an email, not both", u.Name)
			case l.Email != "" && !idp.TrustEmail:
				return nil, fmt.Errorf("user %q: identity provider %q does not set trust_email; link by subject", u.Name, l.IdentityProvider)
			case l.Email != "" && normEmail(l.Email) == "":
				return nil, fmt.Errorf("user %q: %q is not a plain ASCII email address (one @, no spaces or control characters)", u.Name, l.Email)
			case l.Email != "" && d.pseudonymKey == nil:
				return nil, fmt.Errorf("user %q is linked by email: pseudonym_key_file is required (a secret of at least %d bytes that keys the email link ids in tokens)", u.Name, MinPseudonymKey)
			}
			idx, k := d.bySubject, key{l.IdentityProvider, l.Subject}
			if l.Email != "" {
				idx, k = d.byEmail, key{l.IdentityProvider, normEmail(l.Email)}
				id := d.EmailLinkID(l.IdentityProvider, l.Email)
				d.byEmailLink[id], d.emailLinkIDP[id] = up, l.IdentityProvider
			}
			if prev := idx[k]; prev != nil {
				return nil, fmt.Errorf("users %q and %q both claim %s at %q", prev.Name, u.Name, k.value, l.IdentityProvider)
			}
			idx[k] = up
		}
	}
	return d, nil
}

// ErrUnknown is returned for a person who is not linked to a user.
var ErrUnknown = errors.New("people: person not linked to a local user")

// Resolve returns the user an accepted ID-JAG names: by subject first, then
// by email when the verifier returned one (it does so only for identity
// providers with trust_email) and email_verified is true.
func (d *Directory) Resolve(r *idjag.Result) (*User, error) {
	u, _, err := d.ResolveLink(r)
	return u, err
}

// ResolveLink is Resolve that also returns an opaque id of the email link
// used ("" when the person was linked by subject), so a later re-check can
// test exactly that link without the token carrying the address.
func (d *Directory) ResolveLink(r *idjag.Result) (*User, string, error) {
	// email_verified_by_issuer stands in for a missing email_verified only:
	// an issuer that says false is believed.
	_, sent := r.Claims["email_verified"]
	verified := r.EmailVerified || (!sent && d.idps[r.Registration].EmailVerifiedByIssuer)
	return d.ResolveSubject(r.Registration, r.User.Subject, r.Email, verified)
}

// ResolveSubject is ResolveLink for a person named by identity provider and
// subject directly (an Entra person: the tenant entry and oid). email is
// consulted only when emailVerified is true; callers pass it only for
// identity providers that trust email.
func (d *Directory) ResolveSubject(idp, subject, email string, emailVerified bool) (*User, string, error) {
	if subject != "" {
		if u := d.bySubject[key{idp, subject}]; u != nil {
			return u, "", nil
		}
	}
	if email != "" && emailVerified {
		if e := normEmail(email); e != "" {
			if u := d.byEmail[key{idp, e}]; u != nil {
				return u, d.EmailLinkID(idp, e), nil
			}
		}
	}
	return nil, "", ErrUnknown
}

// EmailLinkID is the id of an email link, recorded in tokens and sent
// downstream instead of the address: base64url(HMAC-SHA256(pseudonym key,
// identity provider, 0, normalised email)). Without the key it can't be
// linked to an address, even by guessing.
func (d *Directory) EmailLinkID(idp, email string) string {
	if len(d.pseudonymKey) == 0 {
		// New refuses email links without a key; an id with an empty key
		// could be computed by anyone.
		panic("people: email link id without a pseudonym key")
	}
	mac := hmac.New(sha256.New, d.pseudonymKey)
	mac.Write([]byte(idp + "\x00" + normEmail(email)))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// normEmail returns an email address folded to lower case, or "" if it is
// not plain printable ASCII with exactly one "@" and text on both sides.
// Only ASCII letters are folded: Unicode case folding would let a look-alike
// address (KELVIN SIGN for "k", for example) match another user's link.
func normEmail(s string) string {
	if len(s) > 320 || strings.Count(s, "@") != 1 || strings.HasPrefix(s, "@") || strings.HasSuffix(s, "@") {
		return ""
	}
	b := []byte(s)
	for i, c := range b {
		switch {
		case c <= 0x20 || c >= 0x7f:
			return ""
		case c >= 'A' && c <= 'Z':
			b[i] = c + 32
		}
	}
	return string(b)
}

// Linked reports whether user is still linked the way a token was issued:
// by subject at the identity provider when emailLink is "", else by the
// email link with that id (EmailLinkID) there.
func (d *Directory) Linked(idp, subject, emailLink, user string) bool {
	if emailLink == "" {
		u := d.bySubject[key{idp, subject}]
		return u != nil && u.Name == user
	}
	if d.bySubject[key{idp, subject}] != nil {
		return false // now linked by subject (possibly to someone else): re-issue
	}
	u := d.byEmailLink[emailLink]
	return u != nil && u.Name == user && d.emailLinkIDP[emailLink] == idp
}

// User returns a user by name.
func (d *Directory) User(name string) (*User, bool) {
	u, ok := d.byName[name]
	return u, ok
}

// Names returns every user name.
func (d *Directory) Names() map[string]bool {
	m := make(map[string]bool, len(d.byName))
	for n := range d.byName {
		m[n] = true
	}
	return m
}
