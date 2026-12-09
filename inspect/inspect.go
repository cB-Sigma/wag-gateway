// Package inspect decodes a Workload Authorization Grant (WAG) without
// verifying it and reports every way it departs from
// draft-carleton-workload-authz-grant and the Claude Managed Agents acceptor
// contract. It is meant for humans debugging grants (the wag command-line
// tool and the in-browser decoder); it is not a validator. Use package wag
// to accept grants.
package inspect

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// Severity of a finding.
type Severity string

// Severities.
const (
	// Error: an authorization server following the draft must refuse.
	Error Severity = "error"
	// Warning: allowed but unusual, or refused by some acceptors.
	Warning Severity = "warning"
	// Info: worth knowing.
	Info Severity = "info"
)

// Finding is one observation.
type Finding struct {
	Severity Severity `json:"severity"`
	Code     string   `json:"code"`
	Message  string   `json:"message"`
}

// Report is the result of Inspect.
type Report struct {
	Header   map[string]any `json:"header,omitempty"`
	Claims   map[string]any `json:"claims,omitempty"`
	Findings []Finding      `json:"findings"`
	// Times are the decoded iat/nbf/exp, for display.
	Times map[string]string `json:"times,omitempty"`
}

// Errors reports whether any finding is an error.
func (r *Report) Errors() bool {
	for _, f := range r.Findings {
		if f.Severity == Error {
			return true
		}
	}
	return false
}

// Options adjust the checks.
type Options struct {
	// Now for time checks; default time.Now.
	Now time.Time
	// Audience, if set, is the expected aud.
	Audience string
	// MaxLifetime bounds exp - iat; default 60s.
	MaxLifetime time.Duration
	// Skew tolerance; default 30s.
	Skew time.Duration
}

// Inspect decodes and lints a compact JWS. It never verifies the signature.
func Inspect(token string, opt Options) *Report {
	r := &Report{Findings: []Finding{}}
	add := func(s Severity, code, msg string, args ...any) {
		r.Findings = append(r.Findings, Finding{s, code, fmt.Sprintf(msg, args...)})
	}
	if opt.Now.IsZero() {
		opt.Now = time.Now()
	}
	if opt.MaxLifetime == 0 {
		opt.MaxLifetime = 60 * time.Second
	}
	if opt.Skew == 0 {
		opt.Skew = 30 * time.Second
	}
	token = strings.TrimSpace(token)
	parts := strings.Split(token, ".")
	switch len(parts) {
	case 3:
	case 5:
		add(Error, "malformed", "this is a JWE (five parts); a WAG is a signed JWT (three parts)")
		return r
	default:
		add(Error, "malformed", "a WAG is a compact JWS with three dot-separated parts; this has %d", len(parts))
		return r
	}
	dec := func(name, s string) map[string]any {
		b, err := base64.RawURLEncoding.Strict().DecodeString(s)
		if err != nil {
			add(Error, "malformed", "the %s is not base64url without padding: %v", name, err)
			return nil
		}
		m, dup, err := decodeObject(b)
		if err != nil {
			add(Error, "malformed", "the %s is not a JSON object: %v", name, err)
			return nil
		}
		for _, d := range dup {
			add(Error, "malformed", "the %s has the member %q more than once", name, d)
		}
		return m
	}
	r.Header = dec("header", parts[0])
	r.Claims = dec("payload", parts[1])
	if parts[2] == "" {
		add(Error, "alg_not_allowed", "the signature is empty (unsigned JWT)")
	}
	if r.Header != nil {
		lintHeader(r.Header, add)
	}
	if r.Claims != nil {
		r.Times = lintClaims(r.Claims, opt, add)
	}
	sort.SliceStable(r.Findings, func(i, j int) bool { return rank(r.Findings[i].Severity) < rank(r.Findings[j].Severity) })
	return r
}

func rank(s Severity) int {
	switch s {
	case Error:
		return 0
	case Warning:
		return 1
	}
	return 2
}

type addFn func(s Severity, code, msg string, args ...any)

func lintHeader(h map[string]any, add addFn) {
	typ, ok := h["typ"].(string)
	switch {
	case !ok && h["typ"] == nil:
		add(Error, "typ_invalid", "typ is missing; a WAG has typ oauth-wag+jwt (Claude Tag tokens may omit it)")
	case !ok:
		add(Error, "typ_invalid", "typ is not a string")
	case strings.TrimPrefix(strings.ToLower(typ), "application/") != "oauth-wag+jwt":
		add(Error, "typ_invalid", "typ is %q; a WAG has typ oauth-wag+jwt", typ)
	case typ != "oauth-wag+jwt":
		add(Info, "typ_form", "typ %q is accepted (case-insensitive, application/ optional) but oauth-wag+jwt is the usual form", typ)
	}
	alg, _ := h["alg"].(string)
	switch alg {
	case "ES256":
	case "ES384", "ES512", "EdDSA", "RS256", "PS256":
		add(Warning, "alg_unusual", "alg %s is asymmetric but not ES256; acceptors allow-list algorithms per issuer and Anthropic uses ES256", alg)
	case "":
		add(Error, "malformed", "alg is missing")
	case "none":
		add(Error, "alg_not_allowed", "alg none: unsigned grants must always be refused")
	default:
		if strings.HasPrefix(alg, "HS") {
			add(Error, "alg_not_allowed", "alg %s is HMAC; acceptors must never accept symmetric algorithms", alg)
		} else {
			add(Error, "alg_not_allowed", "alg %s is not a supported asymmetric algorithm", alg)
		}
	}
	if _, ok := h["kid"].(string); !ok {
		add(Warning, "kid_missing", "kid is missing; acceptors select the issuer's key by kid")
	}
	if _, ok := h["crit"]; ok {
		add(Error, "crit_unsupported", "crit is present; WAG acceptors do not support critical extensions")
	}
	for _, p := range []string{"jku", "jwk", "x5u", "x5c"} {
		if _, ok := h[p]; ok {
			add(Error, "malformed", "%s is present; keys must come from the issuer's registration, never from the token", p)
		}
	}
	if _, ok := h["b64"]; ok {
		add(Error, "malformed", "b64 (unencoded payload) is not allowed in a JWT")
	}
}

func lintClaims(c map[string]any, opt Options, add addFn) map[string]string {
	times := map[string]string{}
	str := func(name string) (string, bool) {
		v, present := c[name]
		if !present {
			return "", false
		}
		s, ok := v.(string)
		if !ok {
			add(Error, "claim_invalid", "%s must be a string", name)
		}
		return s, true
	}
	// iss
	if iss, ok := str("iss"); !ok {
		add(Error, "claim_missing", "iss is required")
	} else if iss != "" {
		u, err := url.Parse(iss)
		switch {
		case err != nil || u.Scheme != "https" || u.Host == "":
			add(Error, "claim_invalid", "iss %q must be an https URL", iss)
		case u.RawQuery != "" || u.Fragment != "":
			add(Error, "claim_invalid", "iss must not have a query or fragment")
		}
		if iss == "https://identity.anthropic.com/agents" {
			add(Info, "claude_tag", "this is a Claude Tag token (shared issuer): the acceptor must pin the tenant claim")
		}
	}
	// sub
	if sub, ok := str("sub"); !ok {
		add(Error, "claim_missing", "sub is required")
	} else if sub == "" {
		add(Error, "claim_invalid", "sub is empty")
	}
	// aud
	switch a := c["aud"].(type) {
	case nil:
		add(Error, "claim_missing", "aud is required")
	case string:
		if opt.Audience != "" && a != opt.Audience {
			add(Error, "aud_mismatch", "aud is %q, expected %q", a, opt.Audience)
		}
	case []any:
		if len(a) != 1 {
			add(Error, "claim_invalid", "aud has %d values; it must name exactly one authorization server", len(a))
		} else if s, ok := a[0].(string); !ok {
			add(Error, "claim_invalid", "aud must contain a string")
		} else {
			add(Info, "aud_array", "aud is a one-element array (Anthropic's form); the draft uses a single string; acceptors take both")
			if opt.Audience != "" && s != opt.Audience {
				add(Error, "aud_mismatch", "aud is %q, expected %q", s, opt.Audience)
			}
		}
	default:
		add(Error, "claim_invalid", "aud must be a string or a one-element array")
	}
	// times
	num := func(name string) (time.Time, bool) {
		v, present := c[name]
		if !present {
			return time.Time{}, false
		}
		n, ok := v.(json.Number)
		if !ok {
			add(Error, "claim_invalid", "%s must be a number (NumericDate)", name)
			return time.Time{}, false
		}
		f, err := n.Float64()
		if err != nil || f < 0 || f > 1e11 {
			add(Error, "claim_invalid", "%s is out of range", name)
			return time.Time{}, false
		}
		t := time.Unix(int64(f), 0)
		times[name] = t.UTC().Format(time.RFC3339)
		return t, true
	}
	exp, hasExp := num("exp")
	iat, hasIat := num("iat")
	nbf, hasNbf := num("nbf")
	if _, present := c["exp"]; !present {
		add(Error, "claim_missing", "exp is required")
	}
	if _, present := c["iat"]; !present {
		add(Error, "claim_missing", "iat is required")
	}
	now := opt.Now
	if hasExp && !now.Before(exp.Add(opt.Skew)) {
		add(Error, "expired", "expired %s ago", now.Sub(exp).Round(time.Second))
	}
	if hasNbf && nbf.After(now.Add(opt.Skew)) {
		add(Error, "not_yet_valid", "nbf is %s in the future", nbf.Sub(now).Round(time.Second))
	}
	if hasIat && iat.After(now.Add(opt.Skew)) {
		add(Error, "not_yet_valid", "iat is %s in the future", iat.Sub(now).Round(time.Second))
	}
	if hasExp && hasIat {
		life := exp.Sub(iat)
		switch {
		case life <= 0:
			add(Error, "claim_invalid", "exp is not after iat")
		case life > 11*time.Minute:
			add(Error, "lifetime_exceeded", "lifetime exp-iat is %s; grants are short-lived (Anthropic: 45 s, Claude Tag: 10 min)", life)
		case life > opt.MaxLifetime:
			add(Warning, "lifetime_exceeded", "lifetime exp-iat is %s, more than %s; many acceptors refuse that (Claude Tag tokens live 10 min)", life, opt.MaxLifetime)
		}
		times["lifetime"] = life.String()
	}
	// jti
	if jti, ok := str("jti"); !ok {
		add(Error, "claim_missing", "jti is required; acceptors use it to refuse replays")
	} else if jti == "" {
		add(Error, "claim_invalid", "jti is empty")
	}
	if _, ok := c["cnf"]; ok {
		add(Error, "cnf_unsupported", "cnf is present; proof of possession is not specified for WAG yet, so acceptors refuse it")
	}
	if n, ok := str("nickname"); ok && utf8.RuneCountInString(n) > 64 {
		add(Warning, "nickname_long", "nickname is longer than 64 characters; acceptors may truncate it (it is display-only)")
	}
	if s, ok := str("scope"); ok {
		for _, part := range strings.Split(s, " ") {
			if part == "" {
				add(Error, "claim_invalid", "scope has empty tokens (double or edge spaces)")
				break
			}
		}
	}
	for _, name := range []string{"tenant", "workspace", "agent_id", "platform", "aud_tenant"} {
		_, _ = str(name)
	}
	if _, ok := c["tenant"]; !ok {
		add(Info, "no_tenant", "no tenant claim; acceptors trusting a shared issuer need one to tell organizations apart")
	}
	return times
}

// decodeObject decodes a JSON object with numbers kept as json.Number and
// reports duplicate member names.
func decodeObject(b []byte) (map[string]any, []string, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	tok, err := d.Token()
	if err != nil {
		return nil, nil, err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, nil, fmt.Errorf("not an object")
	}
	m := map[string]any{}
	var dup []string
	for d.More() {
		k, err := d.Token()
		if err != nil {
			return nil, nil, err
		}
		key, _ := k.(string)
		var v any
		if err := d.Decode(&v); err != nil {
			return nil, nil, err
		}
		if _, seen := m[key]; seen {
			dup = append(dup, key)
		}
		m[key] = v
	}
	if _, err := d.Token(); err != nil {
		return nil, nil, err
	}
	if d.More() {
		return nil, nil, fmt.Errorf("trailing data")
	}
	return m, dup, nil
}
