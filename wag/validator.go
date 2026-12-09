package wag

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"time"
	"unicode/utf8"

	jose "github.com/go-jose/go-jose/v4"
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
	// Replay makes each (issuer, tenant, jti) single-use until
	// exp + ClockSkew. Required unless DisableReplay is set; Anthropic
	// requires replay protection.
	Replay ReplayCache
	// DisableReplay explicitly runs without replay protection (e.g. a
	// decoder or a test harness). Never set it in an authorization server.
	DisableReplay bool
	// InsecureAllowHTTPIssuers accepts http:// issuer identifiers. For local
	// development and conformance runs only; the draft requires https.
	InsecureAllowHTTPIssuers bool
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
	replay   ReplayCache
	now      func() time.Time
	hasTag   bool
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
	if opt.Replay == nil && !opt.DisableReplay {
		return nil, errors.New("wag: a replay cache is required (set Options.DisableReplay to run without one)")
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
		if err := r.normalize(opt.InsecureAllowHTTPIssuers); err != nil {
			return nil, fmt.Errorf("wag: %w", err)
		}
		for _, a := range r.Algorithms {
			algSet[supportedAlgorithms[a]] = true
		}
		if r.Profile == ProfileClaudeTag {
			v.hasTag = true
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
			return r.clone(), true
		}
	}
	return Registration{}, false
}

// Registrations returns copies of all normalized registrations.
func (v *Validator) Registrations() []Registration {
	out := make([]Registration, 0, len(v.regs))
	for _, r := range v.regs {
		out = append(out, r.clone())
	}
	return out
}

// Validate checks an assertion and, if a replay cache is configured, consumes
// its jti. It is Check followed by Consume. Every failure is an *Error.
//
// An authorization server that applies policy after validation should call
// Check, then its policy, then Consume, so that a refused request does not
// burn the jti (the check order shared with cB-Sigma/oauth-wag).
func (v *Validator) Validate(ctx context.Context, assertion string) (*Grant, error) {
	g, err := v.Check(ctx, assertion)
	if err != nil {
		return nil, err
	}
	if err := v.Consume(ctx, g); err != nil {
		return nil, err
	}
	return g, nil
}

// Consume records the grant's jti as used. It returns a replay error if the
// jti was already recorded, and fails closed if the cache errors. It is a
// no-op without a replay cache.
func (v *Validator) Consume(ctx context.Context, g *Grant) error {
	if g == nil {
		return errors.New("wag: Consume called with a nil grant")
	}
	if !v.now().Before(g.ExpiresAt.Add(v.skew)) {
		return platformErr(ReasonExpired, "assertion has expired", nil)
	}
	if v.replay == nil {
		return nil
	}
	fresh, err := v.replay.Claim(ctx, ReplayKey(g.Agent, g.JTI), g.ExpiresAt.Add(v.skew))
	if err != nil {
		return unavailableErr(ReasonReplayUnavailable, "replay protection is unavailable; retry later", err)
	}
	if !fresh {
		return platformErr(ReasonReplay, "assertion has already been used (jti replay)", nil)
	}
	return nil
}

// Check validates an assertion without consuming its jti.
//
// Checks run in a fixed order and the first failure wins: malformed input,
// typ, algorithm, crit, iss, registration match, per-issuer algorithm, key
// selection, signature, claim presence and types, cnf, aud, time,
// aud_tenant.
func (v *Validator) Check(ctx context.Context, assertion string) (*Grant, error) {
	hdr, claims, err := decode(assertion)
	if err != nil {
		return nil, err
	}

	// typ: strict unless some registration uses the Claude Tag profile, in
	// which case the per-registration check below decides.
	typOK := typAllowed(ProfileWAG, hdr.typ, hdr.typPresent) || (v.hasTag && typAllowed(ProfileClaudeTag, hdr.typ, hdr.typPresent))
	if !typOK {
		return nil, platformErr(ReasonTypInvalid, "assertion typ must be "+TypWAG, nil)
	}
	if !v.algAllowed(hdr.alg) {
		return nil, platformErr(ReasonAlgNotAllowed, "the signature algorithm is not allowed", nil)
	}
	if hdr.crit {
		return nil, platformErr(ReasonCritUnsupported, "assertion has a crit header, which is not supported", nil)
	}

	jws, err := jose.ParseSignedCompact(assertion, v.algs)
	if err != nil || len(jws.Signatures) != 1 {
		return nil, platformErr(ReasonMalformed, "assertion is not a valid compact JWS", err)
	}

	// iss from the unverified payload only selects a registration. Nothing
	// is trusted until the signature verifies under that registration's keys.
	iss, ok, err := claims.str("iss")
	if !ok {
		return nil, platformErr(ReasonClaimMissing, "assertion has no iss claim", nil)
	}
	if err != nil || iss == "" {
		return nil, platformErr(ReasonClaimInvalid, "iss must be a non-empty string", err)
	}
	reg, err := v.match(iss, claims)
	if err != nil {
		return nil, err
	}
	if !typAllowed(reg.Profile, hdr.typ, hdr.typPresent) {
		return nil, platformErr(ReasonTypInvalid, "assertion typ must be "+TypWAG, nil)
	}
	if !contains(reg.Algorithms, hdr.alg) {
		return nil, platformErr(ReasonAlgNotAllowed, "the signature algorithm is not allowed for this issuer", nil)
	}

	if err := v.verify(ctx, reg, jws, hdr.alg, hdr.kid); err != nil {
		return nil, err
	}

	g, err := v.checkClaims(reg, claims)
	if err != nil {
		return nil, err
	}
	g.Algorithm = hdr.alg
	g.KeyID = hdr.kid
	return g, nil
}

func (v *Validator) algAllowed(alg string) bool {
	for _, a := range v.algs {
		if string(a) == alg {
			return true
		}
	}
	return false
}

type header struct {
	alg, kid, typ string
	typPresent    bool
	crit          bool
}

// decode splits a compact JWS and decodes its protected header and claims,
// rejecting anything that is not three base64url segments with JSON object
// header and payload and no duplicate member names.
func decode(compact string) (header, claimSet, error) {
	var h header
	if len(compact) == 0 {
		return h, claimSet{}, platformErr(ReasonMalformed, "assertion is empty", nil)
	}
	if len(compact) > MaxAssertionBytes {
		return h, claimSet{}, platformErr(ReasonMalformed, "assertion is too large", nil)
	}
	for i := 0; i < len(compact); i++ {
		c := compact[i]
		if !isB64URLOrDot(c) {
			return h, claimSet{}, platformErr(ReasonMalformed, "assertion contains characters outside base64url", nil)
		}
	}
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		return h, claimSet{}, platformErr(ReasonMalformed, "assertion is not a compact JWS (JWE and JSON serialization are not accepted)", nil)
	}
	hb, err := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	if err != nil {
		return h, claimSet{}, platformErr(ReasonMalformed, "assertion header is not base64url", err)
	}
	pb, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil {
		return h, claimSet{}, platformErr(ReasonMalformed, "assertion payload is not base64url", err)
	}
	if _, err := base64.RawURLEncoding.Strict().DecodeString(parts[2]); err != nil {
		return h, claimSet{}, platformErr(ReasonMalformed, "assertion signature is not base64url", err)
	}
	hs, err := parseClaims(hb)
	if err != nil {
		return h, claimSet{}, platformErr(ReasonMalformed, "assertion header is not a JSON object", err)
	}
	claims, err := parseClaims(pb)
	if err != nil {
		return h, claimSet{}, platformErr(ReasonMalformed, "assertion claims are not a valid JSON object", err)
	}
	alg, ok, err := hs.str("alg")
	if err != nil || !ok {
		return h, claimSet{}, platformErr(ReasonMalformed, "assertion header has no alg", err)
	}
	h.alg = alg
	if h.typ, h.typPresent, err = hs.str("typ"); err != nil {
		h.typ = "\x00invalid"
	}
	if kid, ok, err := hs.str("kid"); ok {
		if err != nil {
			return h, claimSet{}, platformErr(ReasonMalformed, "assertion kid is not a string", err)
		}
		h.kid = kid
	}
	_, h.crit = hs.raw["crit"]
	// Never honour key material or locations carried in the assertion, nor
	// unencoded payloads (RFC 7797): refuse them outright.
	for _, p := range []string{"jku", "jwk", "x5u", "x5c", "b64"} {
		if _, ok := hs.raw[p]; ok {
			return h, claimSet{}, platformErr(ReasonMalformed, "assertion header carries "+p+", which is not accepted", nil)
		}
	}
	return h, claims, nil
}

func (v *Validator) match(iss string, c claimSet) (*Registration, error) {
	candidates := v.byIssuer[iss]
	if len(candidates) == 0 {
		return nil, adminErr(ReasonIssuerUnknown, "the assertion's issuer is not a trusted workload identity provider")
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
		return nil, adminErr(ReasonTenantUnknown, "the assertion's tenant is not registered for this issuer")
	case 1:
		return matched[0], nil
	default:
		return nil, adminErr(ReasonIssuerAmbiguous, "the assertion matches more than one issuer registration")
	}
}

func (v *Validator) verify(ctx context.Context, reg *Registration, jws *jose.JSONWebSignature, alg, kid string) error {
	ks, err := reg.Keys.Keys(ctx, kid)
	if err != nil {
		return unavailableErr(ReasonKeysUnavailable, "the workload identity provider's keys could not be obtained; retry later", err)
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
			return platformErr(ReasonKeyNotFound, "assertion has no kid and no single key of the issuer fits its algorithm", nil)
		}
		return platformErr(ReasonKeyNotFound, "assertion kid is not a current signing key of the issuer", nil)
	}
	if kid == "" && len(candidates) > 1 {
		return platformErr(ReasonKeyNotFound, "assertion has no kid and the issuer publishes several keys", nil)
	}
	for _, k := range candidates {
		if _, err := jws.Verify(k.Key); err == nil {
			return nil
		}
	}
	return platformErr(ReasonSignatureInvalid, "assertion signature is invalid", nil)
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
	g.Issuer, _, _ = c.str("iss")

	// Presence and types, in the shared order: sub, aud, exp, iat, jti,
	// then optional claims.
	sub, ok, err := c.str("sub")
	switch {
	case !ok:
		return nil, platformErr(ReasonClaimMissing, "sub is required", nil)
	case err != nil || sub == "" || len(sub) > maxSubjectBytes || !utf8.ValidString(sub):
		return nil, platformErr(ReasonClaimInvalid, "sub must be a non-empty UTF-8 string of at most 1024 bytes", err)
	}
	g.Subject = sub

	if _, present := c.raw["aud"]; !present {
		return nil, platformErr(ReasonClaimMissing, "aud is required", nil)
	}
	aud, err := c.audience()
	if err != nil {
		return nil, platformErr(ReasonClaimInvalid, err.Error(), nil)
	}

	exp, ok, err := c.numericDate("exp")
	if !ok {
		return nil, platformErr(ReasonClaimMissing, "exp is required", nil)
	}
	if err != nil {
		return nil, platformErr(ReasonClaimInvalid, "exp must be a NumericDate", err)
	}
	iat, ok, err := c.numericDate("iat")
	if !ok {
		return nil, platformErr(ReasonClaimMissing, "iat is required", nil)
	}
	if err != nil {
		return nil, platformErr(ReasonClaimInvalid, "iat must be a NumericDate", err)
	}

	jti, ok, err := c.str("jti")
	switch {
	case !ok:
		return nil, platformErr(ReasonClaimMissing, "jti is required", nil)
	case err != nil || jti == "" || len(jti) > maxJTIBytes:
		return nil, platformErr(ReasonClaimInvalid, "jti must be a non-empty string of at most 256 bytes", err)
	}
	g.JTI = jti

	nbf, nbfPresent, err := c.numericDate("nbf")
	if err != nil {
		return nil, platformErr(ReasonClaimInvalid, "nbf must be a NumericDate", err)
	}

	if raw, present := c.raw["scope"]; present {
		var s string
		if isNull(raw) || json.Unmarshal(raw, &s) != nil {
			return nil, platformErr(ReasonClaimInvalid, "scope must be a string", nil)
		}
		scopes, err := ParseScope(s)
		if err != nil {
			return nil, platformErr(ReasonClaimInvalid, "scope claim: "+err.Error(), nil)
		}
		g.Scope, g.ScopePresent = scopes, true
	}

	for _, f := range []struct {
		name string
		dst  *string
	}{
		{"tenant", &g.Tenant}, {"workspace", &g.Workspace}, {"agent_id", &g.AgentID},
		{"platform", &g.Platform}, {"aud_tenant", &g.AudTenant},
	} {
		s, _, err := c.str(f.name)
		if err != nil || len(s) > maxClaimBytes {
			return nil, platformErr(ReasonClaimInvalid, f.name+" must be a string of at most 1024 bytes", err)
		}
		*f.dst = s
	}
	nick, _, err := c.str("nickname")
	if err != nil {
		return nil, platformErr(ReasonClaimInvalid, "nickname must be a string", err)
	}
	g.Nickname = truncateRunes(nick, maxNicknameRunes)

	if _, present := c.raw["cnf"]; present {
		return nil, platformErr(ReasonCnfUnsupported, "assertion has a cnf claim; proof of possession is not supported", nil)
	}

	if !v.aud[aud] {
		return nil, platformErr(ReasonAudMismatch, "aud does not identify this authorization server", nil)
	}
	g.Audience = aud

	now := v.now()
	switch {
	case !now.Before(exp.Add(v.skew)):
		return nil, platformErr(ReasonExpired, "assertion has expired", nil)
	case nbfPresent && nbf.After(now.Add(v.skew)):
		return nil, platformErr(ReasonNotYetValid, "assertion is not yet valid (nbf)", nil)
	case iat.After(now.Add(v.skew)):
		return nil, platformErr(ReasonNotYetValid, "assertion iat is in the future", nil)
	case exp.Sub(iat) > reg.MaxAssertionLifetime:
		return nil, platformErr(ReasonLifetimeExceeded, fmt.Sprintf("assertion lifetime exp-iat exceeds %s", reg.MaxAssertionLifetime), nil)
	case !exp.After(iat):
		return nil, platformErr(ReasonClaimInvalid, "exp must be after iat", nil)
	}
	g.ExpiresAt, g.IssuedAt = exp, iat
	if nbfPresent {
		g.NotBefore = nbf
	}

	_, audTenantPresent := c.raw["aud_tenant"]
	switch {
	case len(reg.AudTenants) == 0 && audTenantPresent:
		return nil, adminErr(ReasonAudTenantInvalid, "assertion names an aud_tenant account but none is configured for this issuer")
	case len(reg.AudTenants) > 0 && !audTenantPresent:
		return nil, adminErr(ReasonAudTenantInvalid, "assertion must name an aud_tenant account for this issuer")
	case len(reg.AudTenants) > 0 && !contains(reg.AudTenants, g.AudTenant):
		return nil, adminErr(ReasonAudTenantInvalid, "aud_tenant does not name an account of this issuer")
	}

	if reg.Profile == ProfileClaudeTag && !tagSubjectOK(g.Subject, reg.tagSubjectPrefix()) {
		return nil, platformErr(ReasonClaimInvalid, "sub does not belong to the pinned organization", nil)
	}

	g.Agent = AgentKey{Issuer: reg.Issuer, Subject: g.Subject}
	if reg.Tenant != nil {
		g.Agent.Tenant = reg.Tenant.Value
	}
	return g, nil
}

// ParseScope splits a space-separated scope string (RFC 6749 section 3.3),
// rejecting invalid characters and empty tokens and dropping duplicates.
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
	for i := 0; i < len(typ); i++ {
		if typ[i] >= 0x80 {
			return false
		}
	}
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
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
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
	// Only a JSON number is a NumericDate. json.Number would also accept a
	// quoted numeric string, so check the token type first.
	if t := bytes.TrimSpace(raw); len(t) == 0 || (t[0] != '-' && (t[0] < '0' || t[0] > '9')) {
		return time.Time{}, true, fmt.Errorf("%s is not a number", name)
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

// tagSubjectOK requires sub to be the organization prefix followed by a
// non-empty agent id without further path segments.
func tagSubjectOK(sub, prefix string) bool {
	rest, ok := strings.CutPrefix(sub, prefix)
	if !ok || rest == "" {
		return false
	}
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if c == '.' || c == '/' || !isB64URLOrDot(c) {
			return false
		}
	}
	return true
}

func isB64URLOrDot(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
}
