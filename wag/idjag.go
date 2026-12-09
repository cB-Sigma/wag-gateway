package wag

// ID-JAG: Identity Assertion JWT Authorization Grants
// (draft-ietf-oauth-identity-assertion-authz-grant-06, as profiled by MCP
// Enterprise-Managed Authorization). An enterprise identity provider issues
// one to a client after single sign-on: "this client may act for this person
// at that authorization server". The client presents it at the token endpoint
// with client authentication.
//
// This file follows the oauth-wag ID-JAG contract (oauth-wag
// docs/design-idjag.md) and reuses the WAG core: the strict JWS and I-JSON
// parser, key sources and selection, signature verification, clock rules and
// the shared replay key. Grants are told apart from WAGs only by typ
// (Dispatch).

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/cB-Sigma/wag-gateway/wag/keys"
)

// ID-JAG constants.
const (
	TypIDJAG = "oauth-id-jag+jwt"
	// GrantProfileIDJAG is advertised in authorization_grant_profiles_supported.
	GrantProfileIDJAG = "urn:ietf:params:oauth:grant-profile:id-jag"
	// DefaultIDJAGMaxLifetime bounds exp - iat unless a registration overrides it.
	DefaultIDJAGMaxLifetime = 300 * time.Second
)

// Additional OAuth error codes and reasons used by ID-JAG.
const (
	CodeInvalidClient = "invalid_client"
	CodeAccessDenied  = "access_denied"

	ReasonActorTokenUnsupported Reason = "actor_token_unsupported"
	ReasonDPoPUnsupported       Reason = "dpop_unsupported"
	ReasonClientAuthRequired    Reason = "client_auth_required"
	ReasonClientMismatch        Reason = "client_mismatch"
	ReasonClientNotAllowed      Reason = "client_not_allowed"
	ReasonResourceMismatch      Reason = "resource_mismatch"

	// ActorClient: the calling client sent a bad request.
	ActorClient Actor = "client"
)

// Dispatch tells grant kinds apart by typ only: "wag" for oauth-wag+jwt (and
// a JWT typ or none, which only the Claude Tag profile accepts), "idjag" for
// oauth-id-jag+jwt, "none" for anything else, including input that is not a
// strictly well-formed compact JWS. It never verifies anything.
func Dispatch(assertion string) string {
	h, _, err := decode(assertion)
	if err != nil {
		return "none"
	}
	switch {
	case h.typOK:
		return "wag"
	case h.typNorm == TypIDJAG:
		return "idjag"
	default:
		return "none"
	}
}

// IDJAGPolicy restricts which grants of a registration are accepted. The zero
// value trusts the identity provider's decision (the client is authenticated
// and the person is named).
type IDJAGPolicy struct {
	// Clients are the allowed client_id values; nil allows any authenticated client.
	Clients []string
	// Subjects, SubjectPrefix and Claims restrict which people, as in WAG.
	// Claims match string (or string array) claims; email and aud_sub only
	// when the registration trusts them. email_verified, a boolean, cannot
	// be matched: use IDJAGResult.EmailVerified.
	Subjects      []string
	SubjectPrefix *string
	Claims        map[string][]string
	// Scopes are the allowed scopes (nil: no restriction). DefaultScope is
	// granted when the grant has no scope claim; it must be within Scopes.
	Scopes       []string
	DefaultScope *string
}

// IDJAGRegistration trusts one identity provider, or one tenant of a
// multi-tenant one.
type IDJAGRegistration struct {
	Name   string
	Issuer string
	Keys   keys.Source
	// Algorithms default to RS256 and ES256.
	Algorithms []string
	// MultiTenant marks an issuer serving many tenants; Tenant (the value of
	// the "tenant" claim) is then required. The claim name is fixed by the
	// draft: an IdP that serves many tenants but names them in another claim
	// (tid, for example) must not be registered as single-tenant, or every
	// tenant would be trusted alike.
	MultiTenant bool
	Tenant      string
	AudTenants  []string
	// MaxAssertionLifetime overrides the verifier's.
	MaxAssertionLifetime time.Duration
	// TrustEmail and TrustAudSub return email / aud_sub for user resolution.
	TrustEmail, TrustAudSub bool
	Policy                  IDJAGPolicy
}

// IDJAGOptions configure an IDJAGValidator.
type IDJAGOptions struct {
	// Issuer is this authorization server's issuer: the only accepted aud.
	Issuer string
	// Resources this server governs; every resource in a grant must be one.
	Resources       []string
	RequireResource bool
	// MultiUse turns off single use (on by default, as the contract).
	MultiUse             bool
	MaxAssertionLifetime time.Duration
	// ClockSkew defaults to 10s when zero; use 1ns for (practically) none.
	ClockSkew                time.Duration
	Replay                   ReplayCache
	InsecureAllowHTTPIssuers bool
	Now                      func() time.Time
}

// IDJAGRequest is what the token endpoint saw besides the assertion.
type IDJAGRequest struct {
	// ClientID is the authenticated client, or nil without client authentication.
	ClientID *string
	// Resource is the RFC 8707 resource parameter, "" if absent or empty
	// (RFC 6749 section 3.1 treats an empty parameter as omitted). The token
	// endpoint must refuse a request that repeats resource: only one value
	// can be checked here.
	Resource string
	// Scope is the scope parameter, nil if absent.
	Scope      *string
	ActorToken bool
	DPoP       bool
}

// IDJAGUser is the stable key for a person: issuer, tenant and subject.
type IDJAGUser struct {
	Issuer, Tenant, Subject string
}

// IDJAGResult is an accepted ID-JAG.
type IDJAGResult struct {
	User         IDJAGUser
	ClientID     string
	Scope        string
	Resources    []string
	Registration string
	// Email and AudSub are set only when the registration trusts them.
	// EmailVerified is the claim's value (false when absent).
	Email         *string
	EmailVerified bool
	AudSub        *string
	Claims        map[string]json.RawMessage

	jti       string
	expiresAt time.Time
	replayKey string // fixed at Check time; later changes to User cannot alter it
}

// IDJAGValidator checks ID-JAGs. It is safe for concurrent use.
type IDJAGValidator struct {
	regs      []*idjagReg
	byIssuer  map[string][]*idjagReg
	issuer    string
	resources []string
	reqRes    bool
	single    bool
	skew      time.Duration
	replay    ReplayCache
	now       func() time.Time
}

type idjagReg struct {
	IDJAGRegistration
	core *Registration // keys and algorithms, for the shared verify step
}

// NewIDJAG builds an IDJAGValidator.
func NewIDJAG(regs []IDJAGRegistration, opt IDJAGOptions) (*IDJAGValidator, error) {
	// Verifier-level problems are reported after the registrations', in the
	// contract's order (tenant_required ... issuer_ambiguous, then
	// verifier_invalid).
	verr := checkIDJAGOptions(&opt)
	v := &IDJAGValidator{
		byIssuer: map[string][]*idjagReg{}, issuer: opt.Issuer, resources: slices.Clone(opt.Resources),
		reqRes: opt.RequireResource, single: !opt.MultiUse, skew: opt.ClockSkew, replay: opt.Replay, now: opt.Now,
	}
	names := map[string]bool{}
	for i := range regs {
		r := regs[i]
		r.Algorithms = slices.Clone(r.Algorithms)
		r.AudTenants = slices.Clone(r.AudTenants)
		// A list that is present but empty would refuse everyone (or, in a
		// careless port, allow everyone): the contract makes it an error.
		emptyList := r.Policy.Clients != nil && len(r.Policy.Clients) == 0 ||
			r.Policy.Subjects != nil && len(r.Policy.Subjects) == 0 ||
			r.Policy.Scopes != nil && len(r.Policy.Scopes) == 0 ||
			r.Policy.SubjectPrefix != nil && *r.Policy.SubjectPrefix == ""
		for _, vs := range r.Policy.Claims {
			emptyList = emptyList || len(vs) == 0
		}
		if emptyList {
			return nil, fmt.Errorf("policy_invalid: registration %q: a policy list (or prefix) is present but empty", r.Name)
		}
		r.Policy.Clients = slices.Clone(r.Policy.Clients)
		r.Policy.Subjects = slices.Clone(r.Policy.Subjects)
		r.Policy.Scopes = slices.Clone(r.Policy.Scopes)
		if r.Policy.Claims != nil {
			claims := make(map[string][]string, len(r.Policy.Claims))
			for k, vs := range r.Policy.Claims {
				claims[k] = slices.Clone(vs)
			}
			r.Policy.Claims = claims
		}
		if p := r.Policy.SubjectPrefix; p != nil {
			c := *p
			r.Policy.SubjectPrefix = &c
		}
		if d := r.Policy.DefaultScope; d != nil {
			c := *d
			r.Policy.DefaultScope = &c
		}
		if r.MultiTenant && r.Tenant == "" {
			return nil, fmt.Errorf("tenant_required: registration %q is multi-tenant but pins no tenant", r.Name)
		}
		if err := checkDevURL(r.Issuer, opt.InsecureAllowHTTPIssuers); err != nil {
			return nil, fmt.Errorf("issuer_invalid: registration %q: %w", r.Name, err)
		}
		if r.Keys == nil || isNilPointer(r.Keys) {
			return nil, fmt.Errorf("keys_missing: registration %q", r.Name)
		}
		if len(r.Algorithms) == 0 {
			r.Algorithms = []string{"RS256", "ES256"}
		}
		for _, a := range r.Algorithms {
			if _, ok := supportedAlgorithms[a]; !ok {
				return nil, fmt.Errorf("alg_forbidden: registration %q: algorithm %q", r.Name, a)
			}
		}
		if r.Name == "" || names[r.Name] {
			return nil, fmt.Errorf("policy_invalid: registration names must be unique and non-empty (%q)", r.Name)
		}
		names[r.Name] = true
		if r.Tenant != "" && !r.MultiTenant {
			return nil, fmt.Errorf("policy_invalid: registration %q pins a tenant without multi_tenant", r.Name)
		}
		if r.MaxAssertionLifetime == 0 && opt.MaxAssertionLifetime > 0 {
			r.MaxAssertionLifetime = opt.MaxAssertionLifetime // an invalid verifier value is reported below
		}
		if r.MaxAssertionLifetime < 0 || r.MaxAssertionLifetime > maxAssertionLifetimeCap {
			return nil, fmt.Errorf("policy_invalid: registration %q: max lifetime must be between 0 (the default) and %s", r.Name, maxAssertionLifetimeCap)
		}
		for name := range r.Policy.Claims {
			if name == "email_verified" {
				// A boolean claim never matches string values; use the
				// result's EmailVerified instead.
				return nil, fmt.Errorf("policy_invalid: registration %q: a policy cannot match email_verified (a boolean); check IDJAGResult.EmailVerified", r.Name)
			}
			if name == "email" && !r.TrustEmail || name == "aud_sub" && !r.TrustAudSub {
				return nil, fmt.Errorf("policy_invalid: registration %q: a policy may match %s only when the registration trusts it", r.Name, name)
			}
		}
		if d := r.Policy.DefaultScope; d != nil {
			ds, err := ParseScope(*d)
			if err != nil {
				return nil, fmt.Errorf("policy_invalid: registration %q: default_scope: %w", r.Name, err)
			}
			for _, s := range ds {
				if r.Policy.Scopes == nil {
					break
				}
				if !slices.Contains(r.Policy.Scopes, s) {
					return nil, fmt.Errorf("policy_invalid: registration %q: default_scope %q is not within scopes", r.Name, s)
				}
			}
		}
		if ki, ok := r.Keys.(interface{ Issuer() string }); ok && ki.Issuer() != "" && ki.Issuer() != r.Issuer {
			return nil, fmt.Errorf("issuer_invalid: registration %q: key source discovers issuer %q", r.Name, ki.Issuer())
		}
		ir := &idjagReg{IDJAGRegistration: r, core: &Registration{Name: r.Name, Issuer: r.Issuer, Keys: r.Keys, Algorithms: r.Algorithms}}
		v.regs = append(v.regs, ir)
	}
	// Ambiguity is decided once every registration is valid, as for WAG.
	for _, ir := range v.regs {
		for _, o := range v.byIssuer[ir.Issuer] {
			if !o.MultiTenant || !ir.MultiTenant || o.Tenant == ir.Tenant {
				return nil, fmt.Errorf("issuer_ambiguous: registrations %q and %q could both match one grant", o.Name, ir.Name)
			}
		}
		v.byIssuer[ir.Issuer] = append(v.byIssuer[ir.Issuer], ir)
	}
	if verr != nil {
		return nil, verr
	}
	return v, nil
}

// checkDevURL applies the URL grammar; with allowHTTP (development only) an
// http:// URL is accepted when its https:// form would be, as for WAG
// registrations.
func checkDevURL(s string, allowHTTP bool) error {
	err := CheckURL(s, allowHTTP, false)
	if err != nil && allowHTTP && strings.HasPrefix(s, "http://") &&
		ValidateIssuerIdentifier("https://"+strings.TrimPrefix(s, "http://")) == nil {
		return nil
	}
	return err
}

// checkIDJAGOptions applies defaults and validates the verifier settings.
func checkIDJAGOptions(opt *IDJAGOptions) error {
	if opt.ClockSkew == 0 {
		opt.ClockSkew = DefaultClockSkew
	}
	if opt.MaxAssertionLifetime == 0 {
		opt.MaxAssertionLifetime = DefaultIDJAGMaxLifetime
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if err := checkDevURL(opt.Issuer, opt.InsecureAllowHTTPIssuers); err != nil {
		return fmt.Errorf("issuer_invalid: verifier issuer: %w", err)
	}
	if len(opt.Resources) == 0 {
		return errors.New("verifier_invalid: resources must list the resources this server governs")
	}
	for _, r := range opt.Resources {
		if r == "" {
			return errors.New("verifier_invalid: empty resource")
		}
	}
	if opt.ClockSkew < 0 || opt.ClockSkew > MaxClockSkew {
		return fmt.Errorf("verifier_invalid: clock skew must be between 0 and %s", MaxClockSkew)
	}
	if opt.MaxAssertionLifetime < 0 || opt.MaxAssertionLifetime > maxAssertionLifetimeCap {
		return fmt.Errorf("verifier_invalid: max lifetime must be between 0 (the default) and %s", maxAssertionLifetimeCap)
	}
	if opt.Replay == nil && !opt.MultiUse {
		return errors.New("verifier_invalid: single use needs a replay cache")
	}
	return nil
}

func clientErr(code string, r Reason, desc string) *Error {
	return &Error{Code: code, Reason: r, Description: desc, Actor: ActorClient}
}

// Check runs every step of the contract except the replay write.
func (v *IDJAGValidator) Check(ctx context.Context, assertion string, req IDJAGRequest) (*IDJAGResult, error) {
	r, err := v.check(ctx, assertion, req)
	return r, markIDJAG(err)
}

// markIDJAG makes error descriptions name the identity provider rather than
// an agent platform.
func markIDJAG(err error) error {
	var e *Error
	if errors.As(err, &e) {
		e.idjag = true
	}
	return err
}

func (v *IDJAGValidator) check(ctx context.Context, assertion string, req IDJAGRequest) (*IDJAGResult, error) {
	// 0. Request checks, before the assertion is parsed.
	switch {
	case req.ActorToken:
		return nil, clientErr(CodeInvalidRequest, ReasonActorTokenUnsupported, "actor_token is not supported")
	case req.DPoP:
		return nil, clientErr(CodeInvalidRequest, ReasonDPoPUnsupported, "DPoP is not supported")
	case req.ClientID == nil:
		return nil, clientErr(CodeInvalidClient, ReasonClientAuthRequired, "an ID-JAG requires client authentication")
	}
	// 1. malformed
	hdr, claims, err := decode(assertion)
	if err != nil {
		return nil, err
	}
	// 2. typ: oauth-id-jag+jwt only.
	if hdr.typNorm != TypIDJAG {
		return nil, platformErr(ReasonTypInvalid, "assertion typ must be "+TypIDJAG, nil)
	}
	// 3. alg, 4. crit, 5. iss: as WAG.
	if _, ok := supportedAlgorithms[hdr.alg]; !ok || !hdr.algOK {
		return nil, platformErr(ReasonAlgNotAllowed, "the signature algorithm is missing or not allowed", nil)
	}
	if hdr.crit {
		return nil, platformErr(ReasonCritUnsupported, "assertion has a crit header, which is not supported", nil)
	}
	iss, ok, err := claims.str("iss")
	if !ok {
		return nil, platformErr(ReasonClaimMissing, "assertion has no iss claim", nil)
	}
	if err != nil || iss == "" {
		return nil, platformErr(ReasonClaimInvalid, "iss must be a non-empty string", err)
	}
	// 6. registration
	reg, err := v.match(iss, claims)
	if err != nil {
		return nil, err
	}
	// 7. per-registration algorithm
	if !slices.Contains(reg.Algorithms, hdr.alg) {
		return nil, platformErr(ReasonAlgNotAllowed, "the signature algorithm is not allowed for this issuer", nil)
	}
	// 8-9. key selection and signature, shared with WAG.
	dot := strings.LastIndexByte(assertion, '.')
	sig, _ := base64.RawURLEncoding.Strict().DecodeString(assertion[dot+1:])
	if err := (&Validator{}).verify(ctx, reg.core, []byte(assertion[:dot]), sig, hdr); err != nil {
		return nil, err
	}
	return v.checkClaims(reg, claims, req)
}

func (v *IDJAGValidator) match(iss string, c claimSet) (*idjagReg, error) {
	cands := v.byIssuer[iss]
	if len(cands) == 0 {
		return nil, adminErr(ReasonIssuerUnknown, "the assertion's issuer is not a trusted identity provider")
	}
	var matched []*idjagReg
	rawTenant, tenantPresent := c.raw["tenant"]
	for _, r := range cands {
		if !r.MultiTenant {
			// A tenant claim means a multi-tenant issuer: a single-tenant
			// registration would merge users of different tenants.
			if !tenantPresent {
				matched = append(matched, r)
			}
			continue
		}
		if t, ok := rawString(rawTenant); ok && t == r.Tenant {
			matched = append(matched, r)
		}
	}
	switch len(matched) {
	case 0:
		return nil, adminErr(ReasonTenantUnknown, "the assertion's tenant is not registered for this issuer")
	case 1:
		return matched[0], nil
	default:
		return nil, adminErr(ReasonIssuerAmbiguous, "the assertion matches more than one identity provider registration")
	}
}

func (v *IDJAGValidator) checkClaims(reg *idjagReg, c claimSet, req IDJAGRequest) (*IDJAGResult, error) {
	inv := func(desc string) (*IDJAGResult, error) { return nil, platformErr(ReasonClaimInvalid, desc, nil) }
	miss := func(name string) (*IDJAGResult, error) {
		return nil, platformErr(ReasonClaimMissing, name+" is required", nil)
	}
	str := func(name string) (string, bool, bool) { // value, present, valid
		raw, present := c.raw[name]
		if !present {
			return "", false, true
		}
		s, ok := rawString(raw)
		return s, true, ok
	}

	// 10. claim presence and types, in the contract's order.
	sub, present, ok := str("sub")
	switch {
	case !present:
		return miss("sub")
	case !ok || sub == "" || len(sub) > maxSubjectBytes:
		return inv(fmt.Sprintf("sub must be a non-empty string of at most %d bytes", maxSubjectBytes))
	}
	rawAud, present := c.raw["aud"]
	if !present {
		return miss("aud")
	}
	auds, ok := audValues(rawAud)
	if !ok {
		return inv("aud must be a string or a non-empty array of strings")
	}
	clientID, present, ok := str("client_id")
	switch {
	case !present:
		return miss("client_id")
	case !ok || clientID == "":
		return inv("client_id must be a non-empty string")
	}
	raw, present := c.raw["exp"]
	if !present {
		return miss("exp")
	}
	exp, ok := jsonNumber(raw)
	if !ok {
		return inv("exp must be a NumericDate")
	}
	raw, present = c.raw["iat"]
	if !present {
		return miss("iat")
	}
	iat, ok := jsonNumber(raw)
	if !ok {
		return inv("iat must be a NumericDate")
	}
	jti, present, ok := str("jti")
	switch {
	case !present:
		return miss("jti")
	case !ok || jti == "" || len(jti) > maxJTIBytes:
		return inv(fmt.Sprintf("jti must be a non-empty string of at most %d bytes", maxJTIBytes))
	}
	if exp <= iat {
		return inv("exp must be after iat")
	}
	nbf, nbfPresent := 0.0, false
	if raw, present := c.raw["nbf"]; present {
		if nbf, ok = jsonNumber(raw); !ok {
			return inv("nbf must be a NumericDate")
		}
		nbfPresent = true
	}
	var grantScope []string
	if s, present, ok := str("scope"); present {
		if !ok {
			return inv("scope must be a string")
		}
		var err error
		if grantScope, err = ParseScope(s); err != nil {
			return inv("scope: " + err.Error())
		}
	}
	var grantRes []string
	if raw, present := c.raw["resource"]; present {
		if grantRes, ok = resourceValues(raw); !ok {
			return inv("resource must be a non-empty string or a non-empty array of unique non-empty strings")
		}
	}
	for _, name := range []string{"tenant", "aud_tenant", "aud_sub", "email"} {
		if _, present, ok := str(name); present && !ok {
			return inv(name + " must be a string")
		}
	}
	emailVerified := false
	if raw, present := c.raw["email_verified"]; present {
		if err := json.Unmarshal(raw, &emailVerified); err != nil || isNull(raw) {
			return inv("email_verified must be a boolean")
		}
	}
	for name, open := range map[string]byte{"act": '{', "authorization_details": '[', "sub_id": '{'} {
		if raw, present := c.raw[name]; present {
			if t := strings.TrimSpace(string(raw)); t == "" || t[0] != open {
				return inv(name + " has the wrong type")
			}
		}
	}

	// 11. cnf
	if _, present := c.raw["cnf"]; present {
		return nil, platformErr(ReasonCnfUnsupported, "assertion has a cnf claim; proof of possession is not supported", nil)
	}
	// 12. aud: exactly this server's issuer.
	if len(auds) != 1 || auds[0] != v.issuer {
		return nil, platformErr(ReasonAudMismatch, "aud does not identify this authorization server (exactly one audience)", nil)
	}
	// 13. time, as WAG.
	now := float64(v.now().UnixNano()) / 1e9
	skew := v.skew.Seconds()
	switch {
	case now >= exp+skew:
		return nil, platformErr(ReasonExpired, "assertion has expired", nil)
	case nbfPresent && nbf > now+skew:
		return nil, platformErr(ReasonNotYetValid, "assertion is not yet valid (nbf)", nil)
	case iat > now+skew:
		return nil, platformErr(ReasonNotYetValid, "assertion iat is in the future", nil)
	case exp-iat > reg.MaxAssertionLifetime.Seconds():
		return nil, platformErr(ReasonLifetimeExceeded, fmt.Sprintf("assertion lifetime exp-iat exceeds %s", reg.MaxAssertionLifetime), nil)
	}
	// 14. aud_tenant, as WAG.
	at, atPresent, _ := str("aud_tenant")
	switch {
	case len(reg.AudTenants) == 0 && atPresent:
		return nil, adminErr(ReasonAudTenantInvalid, "assertion names an aud_tenant account but none is configured for this issuer")
	case len(reg.AudTenants) > 0 && (!atPresent || !slices.Contains(reg.AudTenants, at)):
		return nil, adminErr(ReasonAudTenantInvalid, "aud_tenant must name an account of this issuer")
	}
	// 15. the grant names the authenticated client.
	if clientID != *req.ClientID {
		return nil, clientErr(CodeInvalidGrant, ReasonClientMismatch, "the grant was issued to a different client")
	}
	// 16. policy
	p := reg.Policy
	denied := func(r Reason, desc string) (*IDJAGResult, error) {
		return nil, &Error{Code: CodeAccessDenied, Reason: r, Description: desc, Actor: ActorAdministrator}
	}
	if p.Clients != nil && !slices.Contains(p.Clients, clientID) {
		return denied(ReasonClientNotAllowed, "this client may not use grants from this identity provider")
	}
	if p.Subjects != nil && !slices.Contains(p.Subjects, sub) ||
		p.SubjectPrefix != nil && !strings.HasPrefix(sub, *p.SubjectPrefix) {
		return denied(ReasonAgentNotAllowed, "this user may not obtain tokens here")
	}
	for name, vals := range p.Claims {
		if !idjagClaimMatches(c.raw[name], vals) {
			return denied(ReasonAgentNotAllowed, "this user may not obtain tokens here")
		}
	}
	// 17. resource
	for _, r := range grantRes {
		if !slices.Contains(v.resources, r) {
			return nil, adminErr(ReasonResourceNotAllowed, "the grant names a resource this server does not govern")
		}
	}
	if len(grantRes) == 0 && v.reqRes {
		return nil, platformErr(ReasonResourceMissing, "the grant names no resource", nil)
	}
	granted := grantRes
	if req.Resource != "" {
		pool := grantRes
		if len(pool) == 0 {
			pool = v.resources
		}
		if !slices.Contains(pool, req.Resource) {
			return nil, clientErr(CodeInvalidGrant, ReasonResourceMismatch, "the requested resource is not one the grant allows")
		}
		granted = []string{req.Resource}
	}
	// 18. scope
	var scope []string
	switch {
	case req.Scope != nil && len(SplitScope(*req.Scope)) > 0:
		requested, err := ParseScope(*req.Scope)
		if err != nil {
			return nil, clientErr(CodeInvalidScope, ReasonScopeNotAllowed, "scope parameter: "+err.Error())
		}
		allowed := grantScope
		if len(allowed) == 0 && p.DefaultScope != nil {
			allowed = SplitScope(*p.DefaultScope)
		}
		for _, s := range requested {
			if !slices.Contains(allowed, s) || (p.Scopes != nil && !slices.Contains(p.Scopes, s)) {
				return nil, clientErr(CodeInvalidScope, ReasonScopeNotAllowed, "a requested scope is not allowed")
			}
		}
		scope = requested
	case len(grantScope) > 0:
		for _, s := range grantScope {
			if p.Scopes == nil || slices.Contains(p.Scopes, s) {
				scope = append(scope, s)
			}
		}
		if len(scope) == 0 {
			return denied(ReasonScopeNotAllowed, "none of the grant's scopes is allowed here")
		}
	case p.DefaultScope != nil:
		scope = SplitScope(*p.DefaultScope)
	}

	res := &IDJAGResult{
		User:     IDJAGUser{Issuer: reg.Issuer, Subject: sub},
		ClientID: clientID, Scope: strings.Join(scope, " "), Resources: granted, Registration: reg.Name,
		Claims: c.raw, jti: jti, expiresAt: floatTime(exp),
	}
	tenantClaim, tenant := "", ""
	if reg.MultiTenant {
		tenantClaim, tenant = "tenant", reg.Tenant
	}
	res.replayKey = ReplayKey(reg.Issuer, tenantClaim, tenant, jti)
	if res.Resources == nil {
		res.Resources = []string{}
	}
	if reg.MultiTenant {
		res.User.Tenant = reg.Tenant
	}
	if reg.TrustEmail {
		res.EmailVerified = emailVerified
		if e, present, _ := str("email"); present {
			res.Email = &e
		}
	}
	if reg.TrustAudSub {
		if a, present, _ := str("aud_sub"); present {
			res.AudSub = &a
		}
	}
	return res, nil
}

// Consume performs the single-use step (when enabled).
func (v *IDJAGValidator) Consume(ctx context.Context, r *IDJAGResult) error {
	return markIDJAG(v.consume(ctx, r))
}

func (v *IDJAGValidator) consume(ctx context.Context, r *IDJAGResult) error {
	if r == nil || r.replayKey == "" {
		return errors.New("wag: Consume needs a result returned by Check")
	}
	if !v.now().Before(r.expiresAt.Add(v.skew)) {
		return platformErr(ReasonExpired, "assertion has expired", nil)
	}
	if !v.single {
		return nil
	}
	fresh, err := v.replay.Claim(ctx, IDJAGReplayKey(r), r.expiresAt.Add(v.skew))
	if err != nil {
		return unavailableErr(ReasonReplayUnavailable, "replay protection is unavailable; retry later", err)
	}
	if !fresh {
		return platformErr(ReasonReplay, "assertion has already been used (jti replay)", nil)
	}
	return nil
}

// Verify is Check followed by Consume.
func (v *IDJAGValidator) Verify(ctx context.Context, assertion string, req IDJAGRequest) (*IDJAGResult, error) {
	r, err := v.Check(ctx, assertion, req)
	if err != nil {
		return nil, err
	}
	if err := v.Consume(ctx, r); err != nil {
		return nil, err
	}
	return r, nil
}

// IDJAGReplayKey is the shared replay key of an accepted ID-JAG: the WAG
// function over (iss, "tenant" for a multi-tenant registration else absent,
// the tenant, jti), so one store serves WAG and ID-JAG in every language.
func IDJAGReplayKey(r *IDJAGResult) string { return r.replayKey }

// JTI returns the grant's jti (for logs, hashed by callers).
func (r *IDJAGResult) JTI() string { return r.jti }

// ExpiresAt returns the grant's exp.
func (r *IDJAGResult) ExpiresAt() time.Time { return r.expiresAt }

func resourceValues(raw json.RawMessage) ([]string, bool) {
	if s, ok := rawString(raw); ok {
		return []string{s}, s != ""
	}
	var arr []string
	if err := json.Unmarshal(raw, &arr); err != nil || len(arr) == 0 {
		return nil, false
	}
	seen := map[string]bool{}
	for _, s := range arr {
		if s == "" || seen[s] {
			return nil, false
		}
		seen[s] = true
	}
	return arr, true
}

func idjagClaimMatches(raw json.RawMessage, vals []string) bool {
	if raw == nil {
		return false
	}
	if s, ok := rawString(raw); ok {
		return slices.Contains(vals, s)
	}
	var arr []string
	if err := json.Unmarshal(raw, &arr); err != nil {
		return false
	}
	for _, s := range arr {
		if slices.Contains(vals, s) {
			return true
		}
	}
	return false
}
