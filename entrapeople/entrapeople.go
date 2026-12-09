// Package entrapeople verifies the Microsoft Entra ID access tokens of
// people signed in with Entra, presented to the gateway's token endpoint by a
// client in an RFC 8693 token exchange.
//
// A token is accepted only if it is a delegated (user) v2.0 access token
// issued by a configured tenant for the gateway's own Entra application:
//
//   - signed with RS256 by a key of the tenant (from its v2.0 OpenID
//     Connect metadata, or a configured key source), selected by kid; no key
//     material from the token header is ever used;
//   - iss is exactly https://<authority>/<tenant id>/v2.0 and tid is that
//     tenant id;
//   - aud is the gateway's application (client) id (v2.0 tokens always carry
//     the GUID), ver is "2.0";
//   - exp and nbf hold within the clock skew;
//   - it is a user token: scp is a non-empty scope string, idtyp (if present)
//     is not "app", oid is a GUID that differs from sub;
//   - azp (the calling Entra application) is a GUID that differs from aud,
//     which also refuses ID tokens (whose aud is the client itself), and
//     claims only ID tokens carry (nonce, at_hash, c_hash) are absent.
//
// The person is identified by (tid, oid). email is returned only when the
// tenant entry trusts email and the token says the email's domain owner is
// verified (xms_edov: true); it is never used otherwise.
//
// Entra access tokens are reusable bearer tokens: nothing here treats uti as
// single-use.
package entrapeople

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"strings"
	"time"

	"github.com/cB-Sigma/wag-gateway/wag"
	"github.com/cB-Sigma/wag-gateway/wag/keys"
)

// Limits.
const (
	// MaxTokenBytes bounds an Entra access token (group claims make them
	// large, but past 200 groups Entra emits an overage claim instead).
	MaxTokenBytes = 32 << 10
	// DefaultAuthority is the Entra ID public cloud.
	DefaultAuthority = "https://login.microsoftonline.com"
)

// Reasons specific to Entra subject tokens (logged; the OAuth code is what
// the client sees).
const (
	ReasonVersion    wag.Reason = "entra_token_version"
	ReasonAppOnly    wag.Reason = "entra_app_only_token"
	ReasonIDToken    wag.Reason = "entra_id_token"
	ReasonNotForThis wag.Reason = "entra_audience"
	ReasonGuest      wag.Reason = "entra_guest"
)

var guidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// IsGUID reports whether s is a GUID in lower case.
func IsGUID(s string) bool { return guidPattern.MatchString(s) }

// ConsumerTenant is the tenant of personal Microsoft accounts; it is never
// accepted.
const ConsumerTenant = "9188040d-6c67-4c5b-b112-36a304b66dad"

// Tenant is one trusted Entra tenant and the gateway's application in it.
type Tenant struct {
	// Name is the identity provider name used by users' links and policies.
	Name string
	// TenantID is the tenant's GUID (lower case).
	TenantID string
	// Issuer is <authority>/<tenant id>/v2.0.
	Issuer string
	// AppID is the gateway's Entra application (client) id: the aud of
	// accepted tokens.
	AppID string
	// Keys verify the tenant's tokens.
	Keys keys.Source
	// Clients maps an Entra calling application (azp) to the only gateway
	// client that may present its tokens.
	Clients map[string]Binding
	// AllowGuests accepts guest users (acct 1). Off: only members (acct 0)
	// are accepted, and a token without acct is refused.
	AllowGuests bool
	// RequiredScopes, if set: the token's scp must contain at least one.
	RequiredScopes []string
	// TrustEmail returns the email of tokens with xms_edov true.
	TrustEmail bool
	// RatePerSecond and RateBurst limit token exchanges per person and
	// client.
	RatePerSecond float64
	RateBurst     int
}

// Binding is what a calling Entra application is bound to.
type Binding struct {
	// ClientID is the gateway client that may present the app's tokens.
	ClientID string
	// MinAzpACR is the weakest client authentication of the calling app the
	// token may record (azpacr): 0 public client, 1 client secret, 2
	// certificate or assertion.
	MinAzpACR int
}

// MaxTokenLifetime bounds exp - iat of an accepted token (plus the clock
// skew).
const MaxTokenLifetime = 24 * time.Hour

// IssuerFor returns the v2.0 issuer of a tenant at an authority.
func IssuerFor(authority, tenantID string) string {
	return strings.TrimSuffix(authority, "/") + "/" + tenantID + "/v2.0"
}

// Options configure a Verifier.
type Options struct {
	// ClockSkew for exp and nbf. Default wag.DefaultClockSkew.
	ClockSkew time.Duration
	// Now overrides the clock (tests).
	Now func() time.Time
}

// Verifier checks Entra access tokens against configured tenants.
type Verifier struct {
	byIssuer map[string]*Tenant
	byName   map[string]*Tenant
	opt      Options
}

// New validates the tenants.
func New(tenants []*Tenant, opt Options) (*Verifier, error) {
	v := &Verifier{byIssuer: map[string]*Tenant{}, byName: map[string]*Tenant{}, opt: opt}
	if v.opt.ClockSkew == 0 {
		v.opt.ClockSkew = wag.DefaultClockSkew
	}
	if v.opt.Now == nil {
		v.opt.Now = time.Now
	}
	for _, t := range tenants {
		switch {
		case t.Name == "" || v.byName[t.Name] != nil:
			return nil, fmt.Errorf("entra: tenant names must be unique and non-empty (%q)", t.Name)
		case !IsGUID(t.TenantID) || t.TenantID == ConsumerTenant:
			return nil, fmt.Errorf("entra %q: tenant_id must be an organization's tenant GUID", t.Name)
		case !IsGUID(t.AppID):
			return nil, fmt.Errorf("entra %q: app_id must be the gateway application's client id (a GUID)", t.Name)
		case t.Keys == nil:
			return nil, fmt.Errorf("entra %q: no key source", t.Name)
		case len(t.Clients) == 0:
			return nil, fmt.Errorf("entra %q: map at least one calling application (azp) to a client", t.Name)
		case v.byIssuer[t.Issuer] != nil:
			return nil, fmt.Errorf("entra %q: the tenant is configured twice", t.Name)
		}
		if !strings.HasSuffix(t.Issuer, "/"+t.TenantID+"/v2.0") {
			return nil, fmt.Errorf("entra %q: issuer must end in /<tenant id>/v2.0", t.Name)
		}
		for azp, c := range t.Clients {
			if !IsGUID(azp) || azp == t.AppID || c.ClientID == "" || c.MinAzpACR < 0 || c.MinAzpACR > 2 {
				return nil, fmt.Errorf("entra %q: azp %q must be a client application's GUID other than app_id, mapped to a client", t.Name, azp)
			}
		}
		v.byIssuer[t.Issuer] = t
		v.byName[t.Name] = t
	}
	return v, nil
}

// Tenant returns a configured tenant by name.
func (v *Verifier) Tenant(name string) (*Tenant, bool) {
	t, ok := v.byName[name]
	return t, ok
}

// Tenants returns every tenant.
func (v *Verifier) Tenants() []*Tenant {
	out := make([]*Tenant, 0, len(v.byName))
	for _, t := range v.byName {
		out = append(out, t)
	}
	return out
}

// Result is an accepted token. It never holds the token itself.
type Result struct {
	Tenant *Tenant
	Issuer string
	TID    string
	OID    string
	// Azp is the Entra application that obtained the token.
	Azp string
	// AzpACR is azpacr: 0 public client, 1 secret, 2 certificate.
	AzpACR string
	// Scopes are the delegated scopes (scp) the person consented to.
	Scopes []string
	Expiry time.Time
	// UTIHash is a short hash of uti, for logs.
	UTIHash string
	// Email and EmailVerified are set only for a tenant with TrustEmail and
	// a token with xms_edov true.
	Email         string
	EmailVerified bool
	// Guest is set for a guest user (or, with AllowGuests, a token without
	// acct).
	Guest bool
}

func bad(r wag.Reason, desc string) *wag.Error {
	return &wag.Error{Code: wag.CodeInvalidGrant, Reason: r, Actor: wag.ActorClient, Description: "subject_token: " + desc}
}

func b64urlOrDot(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
}

// Verify checks a token. Refusals are *wag.Error: invalid_grant for a token
// that is not acceptable, temporarily_unavailable when keys can't be had.
func (v *Verifier) Verify(ctx context.Context, token string) (*Result, error) {
	malformed := func(desc string) (*Result, error) {
		return nil, bad(wag.ReasonMalformed, desc)
	}
	if token == "" || len(token) > MaxTokenBytes {
		return malformed("not a usable JWT")
	}
	for i := 0; i < len(token); i++ {
		c := token[i]
		if !b64urlOrDot(c) {
			return malformed("not a compact JWS")
		}
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return malformed("not a compact JWS (encrypted tokens are not accepted)")
	}
	enc := base64.RawURLEncoding.Strict()
	hb, err1 := enc.DecodeString(parts[0])
	pb, err2 := enc.DecodeString(parts[1])
	sig, err3 := enc.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return malformed("not strict base64url")
	}
	h, err := parseObject(hb)
	if err != nil {
		return malformed("header is not a JSON object")
	}
	c, err := parseObject(pb)
	if err != nil {
		return malformed("claims are not a JSON object")
	}
	for _, p := range []string{"jku", "jwk", "x5u", "x5c", "crit", "b64", "zip", "enc"} {
		if _, ok := h[p]; ok {
			return malformed("header member " + p + " is not accepted")
		}
	}
	if raw, ok := h["typ"]; ok {
		if t, ok := str(raw); !ok || !strings.EqualFold(t, "JWT") {
			return malformed("typ must be JWT")
		}
	}
	if alg, _ := str(h["alg"]); alg != "RS256" {
		return nil, bad(wag.ReasonAlgNotAllowed, "alg must be RS256")
	}
	kid, ok := str(h["kid"])
	if !ok || kid == "" || len(kid) > 256 {
		return nil, bad(wag.ReasonKeyNotFound, "kid is required")
	}

	// The issuer picks the tenant; nothing is trusted before the signature.
	iss, _ := str(c["iss"])
	t := v.byIssuer[iss]
	if t == nil {
		return nil, bad(wag.ReasonIssuerUnknown, "the token's issuer is not a trusted Entra tenant (v1.0 tokens are not accepted)")
	}
	ks, err := t.Keys.Keys(ctx, kid)
	if err != nil {
		return nil, &wag.Error{Code: wag.CodeTemporarilyUnavailable, Reason: wag.ReasonKeysUnavailable,
			Description: "the Entra tenant's keys could not be obtained; retry later", Err: err}
	}
	input := []byte(parts[0] + "." + parts[1])
	digest := sha256.Sum256(input)
	verified, found := false, false
	for _, k := range ks {
		if k.KeyID != kid || (k.Algorithm != "" && k.Algorithm != "RS256") || (k.Use != "" && k.Use != "sig") {
			continue
		}
		pub, ok := k.Key.(*rsa.PublicKey)
		if !ok || pub.N.BitLen() < 2048 || len(sig) != pub.Size() {
			continue
		}
		found = true
		if rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig) == nil {
			verified = true
			break
		}
	}
	if !found {
		return nil, bad(wag.ReasonKeyNotFound, "kid is not a current signing key of the tenant")
	}
	if !verified {
		return nil, bad(wag.ReasonSignatureInvalid, "signature is invalid")
	}

	// Claims.
	if ver, _ := str(c["ver"]); ver != "2.0" {
		return nil, bad(ReasonVersion, `only v2.0 access tokens are accepted; set requestedAccessTokenVersion to 2 in the gateway application's manifest`)
	}
	tid, _ := str(c["tid"])
	if tid != t.TenantID || !strings.HasSuffix(iss, "/"+tid+"/v2.0") {
		return nil, bad(wag.ReasonTenantUnknown, "tid does not match the issuer's tenant")
	}
	for _, n := range []string{"nonce", "at_hash", "c_hash"} {
		if _, ok := c[n]; ok {
			return nil, bad(ReasonIDToken, "ID tokens are not accepted; send the person's access token for the gateway")
		}
	}
	aud, ok := audience(c["aud"])
	if !ok || aud != t.AppID {
		return nil, bad(ReasonNotForThis, "aud is not the gateway's Entra application")
	}
	now := v.opt.Now()
	exp, ok := numTime(c["exp"])
	if !ok {
		return nil, bad(wag.ReasonClaimMissing, "exp is required")
	}
	if !now.Before(exp.Add(v.opt.ClockSkew)) {
		return nil, bad(wag.ReasonExpired, "the token has expired")
	}
	if raw, present := c["nbf"]; present {
		nbf, ok := numTime(raw)
		if !ok {
			return nil, bad(wag.ReasonClaimInvalid, "nbf is not a number")
		}
		if now.Add(v.opt.ClockSkew).Before(nbf) {
			return nil, bad(wag.ReasonNotYetValid, "the token is not yet valid")
		}
	}
	iat, ok := numTime(c["iat"])
	if !ok || now.Add(v.opt.ClockSkew).Before(iat) {
		return nil, bad(wag.ReasonClaimInvalid, "iat is missing, invalid or in the future")
	}
	if exp.Sub(iat) > MaxTokenLifetime+v.opt.ClockSkew {
		return nil, bad(wag.ReasonLifetimeExceeded, "the token lives longer than 24 hours")
	}
	// A user token, not an app-only one.
	if raw, present := c["idtyp"]; present {
		if it, ok := str(raw); !ok || it != "user" {
			return nil, bad(ReasonAppOnly, "app-only tokens are not accepted; a person must be signed in")
		}
	}
	scp, ok := str(c["scp"])
	if !ok || strings.TrimSpace(scp) == "" {
		if _, roles := c["roles"]; roles {
			return nil, bad(ReasonAppOnly, "app-only tokens are not accepted; a person must be signed in")
		}
		return nil, bad(ReasonAppOnly, "the token carries no delegated scope (scp); a person must be signed in")
	}
	scopes, err := wag.ParseScope(scp)
	if err != nil {
		return nil, bad(wag.ReasonClaimInvalid, "scp is not a valid scope string")
	}
	if len(t.RequiredScopes) > 0 && !anyOf(scopes, t.RequiredScopes) {
		return nil, bad(wag.ReasonScopeNotAllowed, "the token does not carry the gateway's delegated scope")
	}
	oid, _ := str(c["oid"])
	sub, _ := str(c["sub"])
	if !IsGUID(oid) || sub == "" || sub == oid {
		return nil, bad(ReasonAppOnly, "oid and sub must identify a signed-in person")
	}
	azp, _ := str(c["azp"])
	if !IsGUID(azp) || azp == aud {
		return nil, bad(ReasonIDToken, "azp must name the calling application (and differ from aud)")
	}
	res := &Result{Tenant: t, Issuer: iss, TID: tid, OID: oid, Azp: azp, Scopes: scopes, Expiry: exp}
	res.AzpACR, _ = str(c["azpacr"])
	if uti, ok := str(c["uti"]); ok && uti != "" {
		sum := sha256.Sum256([]byte(uti))
		res.UTIHash = fmt.Sprintf("%x", sum[:8])
	}
	// Members only, unless guests are allowed (acct: 0 member, 1 guest; an
	// optional claim the gateway's app must request).
	acct, acctOK := acctValue(c["acct"])
	switch {
	case acctOK && acct == 0:
	case t.AllowGuests && acctOK && acct == 1:
		res.Guest = true
	case t.AllowGuests && !acctOK:
		res.Guest = true // unknown: treated as a guest
	default:
		return nil, bad(ReasonGuest, "guest users are not accepted, or the token lacks the acct claim")
	}
	// Email only for members, and only with a verified domain owner.
	if t.TrustEmail && !res.Guest {
		email, _ := str(c["email"])
		var edov bool
		if raw, ok := c["xms_edov"]; ok {
			// Entra documents a boolean; accept the JSON true only.
			edov = string(bytes.TrimSpace(raw)) == "true"
		}
		if email != "" && edov {
			res.Email, res.EmailVerified = email, true
		}
	}
	return res, nil
}

// acctValue reads acct as the number 0 or 1 (or the strings "0" and "1").
func acctValue(raw json.RawMessage) (int, bool) {
	switch strings.TrimSpace(string(raw)) {
	case "0", `"0"`:
		return 0, true
	case "1", `"1"`:
		return 1, true
	}
	return 0, false
}

func anyOf(have, want []string) bool {
	for _, w := range want {
		for _, h := range have {
			if h == w {
				return true
			}
		}
	}
	return false
}

// UnverifiedIssuer reads iss without verifying anything (for logs only).
func UnverifiedIssuer(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || len(token) > MaxTokenBytes {
		return ""
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil {
		return ""
	}
	c, err := parseObject(b)
	if err != nil {
		return ""
	}
	s, _ := str(c["iss"])
	return s
}

func audience(raw json.RawMessage) (string, bool) {
	if s, ok := str(raw); ok {
		return s, true
	}
	var l []string
	if json.Unmarshal(raw, &l) == nil && len(l) == 1 {
		return l[0], true
	}
	return "", false
}

func str(raw json.RawMessage) (string, bool) {
	if raw == nil || string(bytes.TrimSpace(raw)) == "null" {
		return "", false
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return "", false
	}
	return s, true
}

func numTime(raw json.RawMessage) (time.Time, bool) {
	if raw == nil {
		return time.Time{}, false
	}
	var f float64
	if json.Unmarshal(raw, &f) != nil || math.IsNaN(f) || f < 0 || f > 1e11 {
		return time.Time{}, false
	}
	sec, frac := math.Modf(f)
	return time.Unix(int64(sec), int64(frac*1e9)), true
}

// parseObject parses a JSON object, refusing duplicate members and trailing
// data.
func parseObject(b []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, errors.New("not an object")
	}
	m := map[string]json.RawMessage{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		name, ok := tok.(string)
		if !ok {
			return nil, errors.New("invalid member name")
		}
		if _, dup := m[name]; dup {
			return nil, fmt.Errorf("duplicate member %q", name)
		}
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return nil, err
		}
		m[name] = val
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing data")
	}
	return m, nil
}
