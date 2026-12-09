package wag

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
	"unicode/utf8"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/cB-Sigma/wag-gateway/replay"
)

// Input bounds.
const (
	MaxAssertionBytes = 16 << 10
	maxSubjectBytes   = 1024
	maxJTIBytes       = 256
	maxClaimBytes     = 1024
	maxScopeBytes     = 4096
	maxNicknameRunes  = 64
)

// Options configures a Validator.
type Options struct {
	// Audiences are the accepted aud values: this authorization server's
	// issuer identifier and, optionally, its token endpoint URL. Required.
	Audiences []string
	// ClockSkew tolerated on exp, iat and nbf. Default 10s, at most 30s.
	ClockSkew time.Duration
	// Replay, if set, makes each (registration, jti) single-use until
	// exp + ClockSkew. Strongly recommended; required by Anthropic.
	Replay replay.Cache
	// Now overrides the clock (tests).
	Now func() time.Time
}

// Validator validates Workload Authorization Grants against a fixed set of
// registrations. It is safe for concurrent use.
type Validator struct {
	regs     []*Registration
	byIssuer map[string][]*Registration
	algs     []jose.SignatureAlgorithm
	aud      map[string]bool
	skew     time.Duration
	replay   replay.Cache
	now      func() time.Time
}

// New builds a Validator. Registrations are copied and checked: names unique,
// issuers well-formed, algorithms allow-listed, and shared issuers pinned to
// distinct values of one tenant claim.
func New(regs []Registration, opt Options) (*Validator, error) {
	if len(opt.Audiences) == 0 {
		return nil, errors.New("wag: at least one audience (this server's issuer identifier) is required")
	}
	for _, a := range opt.Audiences {
		if a == "" || strings.TrimSpace(a) != a {
			return nil, fmt.Errorf("wag: invalid audience %q", a)
		}
	}
	if opt.ClockSkew == 0 {
		opt.ClockSkew = DefaultClockSkew
	}
	if opt.ClockSkew < 0 || opt.ClockSkew > MaxClockSkew {
		return nil, fmt.Errorf("wag: clock skew must be between 0 and %s", MaxClockSkew)
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	v := &Validator{
		byIssuer: map[string][]*Registration{},
		aud:      map[string]bool{},
		skew:     opt.ClockSkew,
		replay:   opt.Replay,
		now:      opt.Now,
	}
	for _, a := range opt.Audiences {
		v.aud[a] = true
	}
	algSet := map[jose.SignatureAlgorithm]bool{}
	for i := range regs {
		r := regs[i]
		r.Algorithms = append([]string(nil), r.Algorithms...)
		r.AudTenants = append([]string(nil), r.AudTenants...)
		if r.Tenant != nil {
			t := *r.Tenant
			r.Tenant = &t
		}
		if err := r.normalize(); err != nil {
			return nil, fmt.Errorf("wag: %w", err)
		}
		for _, a := range r.Algorithms {
			algSet[supportedAlgorithms[a]] = true
		}
		v.regs = append(v.regs, &r)
		v.byIssuer[r.Issuer] = append(v.byIssuer[r.Issuer], &r)
	}
	if err := checkRegistrations(v.regs); err != nil {
		return nil, fmt.Errorf("wag: %w", err)
	}
	for a := range algSet {
		v.algs = append(v.algs, a)
	}
	return v, nil
}

// Registration returns the normalized registration with the given name.
func (v *Validator) Registration(name string) (Registration, bool) {
	for _, r := range v.regs {
		if r.Name == name {
			return *r, true
		}
	}
	return Registration{}, false
}

// Registrations returns copies of all normalized registrations.
func (v *Validator) Registrations() []Registration {
	out := make([]Registration, 0, len(v.regs))
	for _, r := range v.regs {
		out = append(out, *r)
	}
	return out
}

// Validate checks an assertion and returns the validated grant. Every
// failure is an *Error.
func (v *Validator) Validate(ctx context.Context, assertion string) (*Grant, error) {
	if len(assertion) == 0 {
		return nil, platformErr("assertion is empty", nil)
	}
	if len(assertion) > MaxAssertionBytes {
		return nil, platformErr("assertion is too large", nil)
	}
	if strings.Count(assertion, ".") != 2 {
		return nil, platformErr("assertion is not a compact JWS (JWE and JSON serialization are not accepted)", nil)
	}
	if len(v.algs) == 0 {
		return nil, adminErr("no workload identity provider is registered")
	}

	jws, err := jose.ParseSignedCompact(assertion, v.algs)
	if err != nil {
		return nil, platformErr("assertion is malformed or uses a signature algorithm that is not allowed", err)
	}
	if len(jws.Signatures) != 1 {
		return nil, platformErr("assertion must carry exactly one signature", nil)
	}
	hdr := jws.Signatures[0].Protected
	if _, ok := hdr.ExtraHeaders["crit"]; ok {
		return nil, platformErr("assertion has a crit header, which is not supported", nil)
	}
	alg := hdr.Algorithm
	typ, typPresent, err := headerString(hdr.ExtraHeaders, jose.HeaderType)
	if err != nil {
		return nil, platformErr("assertion typ header is not a string", err)
	}

	// Parse claims from the unverified payload only to select a registration.
	// Nothing below is trusted until the signature verifies under that
	// registration's keys.
	claims, err := parseClaims(jws.UnsafePayloadWithoutVerification())
	if err != nil {
		return nil, platformErr("assertion claims are not a valid JSON object", err)
	}
	iss, ok, err := claims.str("iss")
	if err != nil || !ok || iss == "" {
		return nil, platformErr("assertion has no iss claim", err)
	}
	reg, err := v.match(iss, claims)
	if err != nil {
		return nil, err
	}

	if !typAllowed(reg.Profile, typ, typPresent) {
		return nil, platformErr(fmt.Sprintf("assertion typ must be %q", TypWAG), nil)
	}
	if !contains(reg.Algorithms, alg) {
		return nil, platformErr(fmt.Sprintf("signature algorithm %s is not allowed for this issuer", alg), nil)
	}
	if err := ValidateIssuerIdentifier(iss); err != nil {
		return nil, platformErr("iss is not a valid issuer identifier", err)
	}

	if err := v.verify(ctx, reg, jws, alg, hdr.KeyID); err != nil {
		return nil, err
	}

	g, err := v.checkClaims(reg, claims)
	if err != nil {
		return nil, err
	}
	g.Algorithm = alg
	g.KeyID = hdr.KeyID

	if v.replay != nil {
		ns := reg.Issuer
		if reg.Tenant != nil {
			ns += "\x00" + reg.Tenant.Value
		}
		fresh, err := v.replay.Claim(ctx, replay.Key(ns, g.JTI), g.ExpiresAt.Add(v.skew))
		if err != nil {
			return nil, unavailableErr("replay protection is unavailable; retry later", err)
		}
		if !fresh {
			return nil, platformErr("assertion has already been used (jti replay)", nil)
		}
	}
	return g, nil
}

func (v *Validator) match(iss string, c claimSet) (*Registration, error) {
	candidates := v.byIssuer[iss]
	if len(candidates) == 0 {
		return nil, adminErr("the assertion's issuer is not a trusted workload identity provider")
	}
	var matched []*Registration
	for _, r := range candidates {
		if r.Tenant == nil {
			matched = append(matched, r)
			continue
		}
		val, ok, err := c.str(r.Tenant.Claim)
		if err == nil && ok && val == r.Tenant.Value {
			matched = append(matched, r)
		}
	}
	switch len(matched) {
	case 0:
		return nil, adminErr("the assertion's tenant is not registered for this issuer")
	case 1:
		return matched[0], nil
	default:
		return nil, adminErr("the assertion matches more than one issuer registration")
	}
}

func (v *Validator) verify(ctx context.Context, reg *Registration, jws *jose.JSONWebSignature, alg, kid string) error {
	ks, err := reg.Keys.Keys(ctx, kid)
	if err != nil {
		return unavailableErr("the workload identity provider's keys could not be obtained; retry later", err)
	}
	var candidates []jose.JSONWebKey
	for _, k := range ks {
		if kid != "" && k.KeyID != kid {
			continue
		}
		if k.Algorithm != "" && k.Algorithm != alg {
			continue
		}
		if !keyFitsAlg(k.Key, alg) {
			continue
		}
		candidates = append(candidates, k)
	}
	if len(candidates) == 0 {
		if kid == "" {
			return platformErr("assertion has no kid and no single key of the issuer fits its algorithm", nil)
		}
		return platformErr("assertion kid is not a current signing key of the issuer", nil)
	}
	if kid == "" && len(candidates) > 1 {
		return platformErr("assertion has no kid and the issuer publishes several keys", nil)
	}
	for _, k := range candidates {
		if _, err := jws.Verify(k.Key); err == nil {
			return nil
		}
	}
	return platformErr("assertion signature is invalid", nil)
}

func keyFitsAlg(key any, alg string) bool {
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		switch alg {
		case "ES256":
			return k.Curve == elliptic.P256()
		case "ES384":
			return k.Curve == elliptic.P384()
		case "ES512":
			return k.Curve == elliptic.P521()
		}
	case ed25519.PublicKey:
		return alg == "EdDSA"
	case *rsa.PublicKey:
		return (alg == "RS256" || alg == "PS256") && k.N.BitLen() >= 2048
	}
	return false
}

func (v *Validator) checkClaims(reg *Registration, c claimSet) (*Grant, error) {
	g := &Grant{Registration: reg.Name, Claims: c.raw}
	var err error
	var ok bool

	g.Issuer, _, _ = c.str("iss")

	if g.Subject, ok, err = c.str("sub"); err != nil || !ok || g.Subject == "" {
		return nil, platformErr("sub must be a non-empty string", err)
	}
	if len(g.Subject) > maxSubjectBytes || !utf8.ValidString(g.Subject) {
		return nil, platformErr("sub is too long or not valid UTF-8", nil)
	}
	if g.JTI, ok, err = c.str("jti"); err != nil || !ok || g.JTI == "" {
		return nil, platformErr("jti must be a non-empty string", err)
	}
	if len(g.JTI) > maxJTIBytes {
		return nil, platformErr("jti is too long", nil)
	}

	aud, err := c.audience()
	if err != nil {
		return nil, platformErr(err.Error(), nil)
	}
	if !v.aud[aud] {
		return nil, platformErr("aud does not identify this authorization server", nil)
	}
	g.Audience = aud

	exp, ok, err := c.numericDate("exp")
	if err != nil || !ok {
		return nil, platformErr("exp must be a NumericDate", err)
	}
	iat, ok, err := c.numericDate("iat")
	if err != nil || !ok {
		return nil, platformErr("iat must be a NumericDate", err)
	}
	nbf, nbfPresent, err := c.numericDate("nbf")
	if err != nil {
		return nil, platformErr("nbf must be a NumericDate", err)
	}
	g.ExpiresAt, g.IssuedAt = exp, iat
	if nbfPresent {
		g.NotBefore = nbf
	}

	now := v.now()
	if !now.Before(exp.Add(v.skew)) {
		return nil, platformErr("assertion has expired", nil)
	}
	if iat.After(now.Add(v.skew)) {
		return nil, platformErr("assertion iat is in the future", nil)
	}
	if nbfPresent && nbf.After(now.Add(v.skew)) {
		return nil, platformErr("assertion is not yet valid (nbf)", nil)
	}
	if !exp.After(iat) {
		return nil, platformErr("exp must be after iat", nil)
	}
	if exp.Sub(iat) > reg.MaxAssertionLifetime {
		return nil, platformErr(fmt.Sprintf("assertion lifetime exp-iat exceeds %s", reg.MaxAssertionLifetime), nil)
	}

	if _, present := c.raw["cnf"]; present {
		return nil, platformErr("assertion has a cnf claim; proof of possession is not supported", nil)
	}

	for _, f := range []struct {
		name string
		dst  *string
	}{
		{"tenant", &g.Tenant}, {"workspace", &g.Workspace}, {"agent_id", &g.AgentID},
		{"platform", &g.Platform}, {"aud_tenant", &g.AudTenant},
	} {
		s, _, err := c.str(f.name)
		if err != nil {
			return nil, platformErr(f.name+" must be a string", err)
		}
		if len(s) > maxClaimBytes {
			return nil, platformErr(f.name+" is too long", nil)
		}
		*f.dst = s
	}

	_, audTenantPresent := c.raw["aud_tenant"]
	switch {
	case len(reg.AudTenants) == 0 && audTenantPresent:
		return nil, adminErr("assertion names an aud_tenant account but none is configured for this issuer")
	case len(reg.AudTenants) > 0 && !audTenantPresent:
		return nil, platformErr("assertion must name an aud_tenant account for this issuer", nil)
	case len(reg.AudTenants) > 0 && !contains(reg.AudTenants, g.AudTenant):
		return nil, adminErr("aud_tenant does not name an account of this issuer")
	}

	if raw, present := c.raw["scope"]; present {
		var s string
		if isNull(raw) {
			return nil, platformErr("scope must be a string", nil)
		}
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, platformErr("scope must be a string", err)
		}
		scopes, err := ParseScope(s)
		if err != nil {
			return nil, platformErr("scope claim: "+err.Error(), nil)
		}
		g.Scope, g.ScopePresent = scopes, true
	}

	if nick, _, err := c.str("nickname"); err == nil {
		g.Nickname = truncateRunes(nick, maxNicknameRunes)
	}

	g.Agent = AgentKey{Issuer: reg.Issuer, Subject: g.Subject}
	if reg.Tenant != nil {
		g.Agent.Tenant = reg.Tenant.Value
	}
	return g, nil
}

// ParseScope splits a space-separated scope string (RFC 6749 section 3.3),
// rejecting invalid characters, empty tokens and duplicates.
func ParseScope(s string) ([]string, error) {
	if len(s) > maxScopeBytes {
		return nil, errors.New("scope is too long")
	}
	if s == "" {
		return []string{}, nil
	}
	parts := strings.Split(s, " ")
	seen := map[string]bool{}
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			return nil, errors.New("scope has empty tokens")
		}
		for i := 0; i < len(p); i++ {
			ch := p[i]
			if ch < 0x21 || ch == 0x22 || ch == 0x5c || ch > 0x7e {
				return nil, errors.New("scope has invalid characters")
			}
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out, nil
}

// typAllowed compares typ per RFC 7515 section 4.1.9: case-insensitive, with
// an optional "application/" prefix.
func typAllowed(p Profile, typ string, present bool) bool {
	norm := strings.ToLower(typ)
	norm = strings.TrimPrefix(norm, "application/")
	if present && norm == TypWAG {
		return true
	}
	if p == ProfileClaudeTag {
		return !present || norm == "jwt"
	}
	return false
}

func headerString(m map[jose.HeaderKey]any, k jose.HeaderKey) (string, bool, error) {
	v, ok := m[k]
	if !ok {
		return "", false, nil
	}
	s, ok := v.(string)
	if !ok {
		return "", true, errors.New("not a string")
	}
	return s, true, nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func truncateRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n])
}

// claimSet is the top-level JSON object of the claims, with duplicate member
// names rejected so that every consumer sees the same value.
type claimSet struct {
	raw map[string]json.RawMessage
}

func parseClaims(payload []byte) (claimSet, error) {
	dec := json.NewDecoder(bytes.NewReader(payload))
	tok, err := dec.Token()
	if err != nil {
		return claimSet{}, err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return claimSet{}, errors.New("claims are not a JSON object")
	}
	raw := map[string]json.RawMessage{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return claimSet{}, err
		}
		name, ok := tok.(string)
		if !ok {
			return claimSet{}, errors.New("invalid member name")
		}
		if _, dup := raw[name]; dup {
			return claimSet{}, fmt.Errorf("duplicate claim %q", name)
		}
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return claimSet{}, err
		}
		raw[name] = val
	}
	if _, err := dec.Token(); err != nil { // closing brace
		return claimSet{}, err
	}
	if _, err := dec.Token(); err == nil {
		return claimSet{}, errors.New("trailing data after claims")
	}
	return claimSet{raw: raw}, nil
}

// str returns a string claim. ok is false if absent; err if present but not
// a string.
func (c claimSet) str(name string) (string, bool, error) {
	raw, present := c.raw[name]
	if !present {
		return "", false, nil
	}
	var s string
	if isNull(raw) {
		return "", true, fmt.Errorf("%s is null", name)
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", true, fmt.Errorf("%s is not a string", name)
	}
	return s, true, nil
}

func isNull(raw json.RawMessage) bool {
	return string(bytes.TrimSpace(raw)) == "null"
}

func (c claimSet) numericDate(name string) (time.Time, bool, error) {
	raw, present := c.raw[name]
	if !present {
		return time.Time{}, false, nil
	}
	var n json.Number
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&n); err != nil {
		return time.Time{}, true, fmt.Errorf("%s is not a number", name)
	}
	f, err := n.Float64()
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 || f > 1e11 {
		return time.Time{}, true, fmt.Errorf("%s is out of range", name)
	}
	sec, frac := math.Modf(f)
	return time.Unix(int64(sec), int64(frac*1e9)), true, nil
}

// audience returns the single audience value: a string, or an array with
// exactly one string.
func (c claimSet) audience() (string, error) {
	raw, present := c.raw["aud"]
	if !present {
		return "", errors.New("aud is required")
	}
	var s string
	if isNull(raw) {
		return "", errors.New("aud must not be null")
	}
	if err := json.Unmarshal(raw, &s); err == nil {
		return s, nil
	}
	var arr []string
	if err := json.Unmarshal(raw, &arr); err != nil {
		return "", errors.New("aud must be a string or an array of one string")
	}
	if len(arr) != 1 {
		return "", errors.New("aud must name exactly one audience")
	}
	return arr[0], nil
}
