// Package vectors runs the language-neutral WAG test vectors of
// cB-Sigma/oauth-wag (testdata/verify.json) against wag-gateway's validator
// and policy engine, so every implementation reaches the same decision with
// the same reason code.
package vectors

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cB-Sigma/wag-gateway/policy"
	"github.com/cB-Sigma/wag-gateway/replay"
	"github.com/cB-Sigma/wag-gateway/wag"
	"github.com/cB-Sigma/wag-gateway/wag/keys"
)

const (
	claudeTagIssuer = "https://identity.anthropic.com/agents"
	claudeTagJWKS   = "https://identity.anthropic.com/agents/jwks.json"
	anyResource     = "urn:oauth-wag-vectors:any-resource"
)

type file struct {
	ReplayKeys []struct {
		Issuer      string  `json:"issuer"`
		TenantClaim *string `json:"tenant_claim"`
		TenantValue *string `json:"tenant_value"`
		JTI         string  `json:"jti"`
		Key         string  `json:"key"`
	} `json:"replay_keys"`
	Cases []vcase `json:"cases"`
}

type vcase struct {
	ID            string                `json:"id"`
	Verifier      json.RawMessage       `json:"verifier"`
	Registrations []json.RawMessage     `json:"registrations"`
	HTTP          map[string][]fakeResp `json:"http"`
	ExpectFetches map[string]int        `json:"expect_fetches"`
	ReplayStore   string                `json:"replay_store"`
	ConfigError   string                `json:"expect_config_error"`
	Steps         []step                `json:"steps"`
}

type verifier struct {
	Issuer             string  `json:"issuer"`
	TokenEndpoint      *string `json:"token_endpoint"`
	ClockSkew          float64 `json:"clock_skew"`
	MaxLifetime        float64 `json:"max_lifetime"`
	RequireResource    bool    `json:"require_resource"`
	KeyCacheTTL        float64 `json:"key_cache_ttl"`
	KeyRefetchInterval float64 `json:"key_refetch_interval"`
}

// parseVerifier reads the shared config's verifier object strictly: unknown
// members, wrong types and nulls (other than token_endpoint) are
// verifier_invalid.
func parseVerifier(raw json.RawMessage) (verifier, error) {
	var v verifier
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return v, errors.New("verifier_invalid")
	}
	for k, val := range m {
		if string(val) == "null" && k != "token_endpoint" {
			return v, errors.New("verifier_invalid: null " + k)
		}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		return v, fmt.Errorf("verifier_invalid: %w", err)
	}
	return v, nil
}

type registration struct {
	ID        string          `json:"id"`
	Issuer    *string         `json:"issuer"`
	JWKS      json.RawMessage `json:"jwks"`
	JWKSURI   *string         `json:"jwks_uri"`
	Discovery *string         `json:"discovery"`
	Tenant    *struct {
		Claim string `json:"claim"`
		Value string `json:"value"`
	} `json:"tenant"`
	AudTenants  []string `json:"aud_tenants"`
	Algorithms  []string `json:"algorithms"`
	MaxLifetime *float64 `json:"max_lifetime"`
	Profile     string   `json:"profile"`
	Policy      *pol     `json:"policy"`
}

type pol struct {
	Subjects      []string            `json:"subjects"`
	SubjectPrefix *string             `json:"subject_prefix"`
	Claims        map[string][]string `json:"claims"`
	Scopes        []string            `json:"scopes"`
	DefaultScope  *string             `json:"default_scope"`
	Resources     []string            `json:"resources"`
}

type fakeResp struct {
	Status int             `json:"status"`
	JSON   json.RawMessage `json:"json"`
	Body   *string         `json:"body"`
}

type step struct {
	Now     float64 `json:"now"`
	Request struct {
		Assertion string  `json:"assertion"`
		Resource  string  `json:"resource"`
		Scope     *string `json:"scope"`
	} `json:"request"`
	Expect struct {
		OK     bool   `json:"ok"`
		Error  string `json:"error"`
		Reason string `json:"reason"`
		Agent  *struct {
			Issuer  string  `json:"issuer"`
			Tenant  *string `json:"tenant"`
			Subject string  `json:"subject"`
		} `json:"agent"`
		Scope  *string                    `json:"scope"`
		Claims map[string]json.RawMessage `json:"claims"`
	} `json:"expect"`
}

func load(t *testing.T) *file {
	t.Helper()
	b, err := os.ReadFile("testdata/verify.json")
	if err != nil {
		t.Fatal(err)
	}
	var f file
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	return &f
}

func TestReplayKeys(t *testing.T) {
	f := load(t)
	if len(f.ReplayKeys) == 0 {
		t.Fatal("no replay_keys")
	}
	for _, rk := range f.ReplayKeys {
		claim, value := "", ""
		if rk.TenantClaim != nil {
			claim = *rk.TenantClaim
		}
		if rk.TenantValue != nil {
			value = *rk.TenantValue
		}
		if got := wag.ReplayKey(rk.Issuer, claim, value, rk.JTI); got != rk.Key {
			t.Errorf("replay key for %+v: got %s want %s", rk, got, rk.Key)
		}
	}
}

// fakeHTTP serves the case's responses; unlisted URLs fail like a network
// error. It counts requests per URL.
type fakeHTTP struct {
	mu     sync.Mutex
	resp   map[string][]fakeResp
	counts map[string]int
}

func (f *fakeHTTP) RoundTrip(r *http.Request) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u := r.URL.String()
	list, ok := f.resp[u]
	if !ok || len(list) == 0 {
		return nil, errors.New("network error (unlisted URL)")
	}
	n := f.counts[u]
	f.counts[u]++
	fr := list[min(n, len(list)-1)]
	var body []byte
	switch {
	case fr.Body != nil:
		body = []byte(*fr.Body)
	case fr.JSON != nil:
		body = fr.JSON
	}
	return &http.Response{StatusCode: fr.Status, Body: io.NopCloser(bytes.NewReader(body)), Header: http.Header{}, Request: r}, nil
}

type failingStore struct{}

func (failingStore) Claim(context.Context, string, time.Time) (bool, error) {
	return false, errors.New("store down")
}

func secs(f float64) time.Duration { return time.Duration(f * float64(time.Second)) }

type built struct {
	v      *wag.Validator
	eng    *policy.Engine
	pols   map[string]*pol
	fake   *fakeHTTP
	clock  *time.Time
	reqRes bool
}

func build(c *vcase) (*built, error) {
	vr, err := parseVerifier(c.Verifier)
	if err != nil {
		return nil, err
	}
	if wag.CheckURL(vr.Issuer, true, false) != nil {
		return nil, errors.New("issuer_invalid: verifier issuer")
	}
	clock := time.Unix(0, 0)
	b := &built{fake: &fakeHTTP{resp: c.HTTP, counts: map[string]int{}}, clock: &clock, pols: map[string]*pol{}, reqRes: vr.RequireResource}
	now := func() time.Time { return *b.clock }
	client := &http.Client{Transport: b.fake, Timeout: 5 * time.Second}
	if vr.ClockSkew < 0 || vr.ClockSkew > 60 || vr.MaxLifetime < 1 || vr.KeyCacheTTL < 1 || vr.KeyRefetchInterval < 1 {
		return nil, errors.New("verifier_invalid")
	}
	var regs []wag.Registration
	var rules []policy.Rule
	names := map[string]bool{}
	for _, rawReg := range c.Registrations {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(rawReg, &fields); err != nil || fields == nil {
			return nil, errors.New("policy_invalid: registration is not an object")
		}
		for k, val := range fields {
			switch {
			case string(val) != "null":
			case k == "policy":
				return nil, errors.New("policy_missing")
			default:
				return nil, errors.New("policy_invalid: null " + k)
			}
		}
		// The contract checks the issuer before the policy.
		if raw, ok := fields["issuer"]; ok {
			var iss string
			if json.Unmarshal(raw, &iss) != nil || wag.CheckURL(iss, false, false) != nil {
				return nil, errors.New("issuer_invalid: registration issuer")
			}
		}
		var r registration
		dec := json.NewDecoder(bytes.NewReader(rawReg))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&r); err != nil {
			return nil, fmt.Errorf("policy_invalid: %w", err)
		}
		if r.ID == "" {
			return nil, errors.New("policy_invalid: missing id")
		}
		reg := wag.Registration{Name: r.ID, Algorithms: r.Algorithms, AudTenants: r.AudTenants}
		if r.Algorithms != nil && len(r.Algorithms) == 0 {
			return nil, errors.New("alg_forbidden: empty list")
		}
		if r.AudTenants != nil && len(r.AudTenants) == 0 {
			return nil, errors.New("policy_invalid: empty aud_tenants")
		}
		if r.Tenant != nil {
			reg.Tenant = &wag.TenantPin{Claim: r.Tenant.Claim, Value: r.Tenant.Value}
		}
		ml := vr.MaxLifetime
		if r.MaxLifetime != nil {
			if *r.MaxLifetime <= 0 {
				return nil, errors.New("policy_invalid: max_lifetime")
			}
			ml = *r.MaxLifetime
		}
		reg.MaxAssertionLifetime = secs(ml)
		if r.Profile == "claude_tag" {
			if r.Tenant == nil {
				return nil, errors.New("tenant_required")
			}
			if r.Issuer != nil || r.JWKS != nil || r.JWKSURI != nil || r.Discovery != nil || r.Algorithms != nil {
				return nil, errors.New("policy_invalid: claude tag fixes issuer, keys and algorithms")
			}
			reg.Profile = wag.ProfileClaudeTag
			reg.Issuer = claudeTagIssuer
			reg.MaxAssertionLifetime = 600 * time.Second
			u := claudeTagJWKS
			r.JWKSURI = &u
		} else if r.Issuer != nil {
			reg.Issuer = *r.Issuer
		}
		nsrc := 0
		for _, set := range []bool{r.JWKS != nil, r.JWKSURI != nil, r.Discovery != nil} {
			if set {
				nsrc++
			}
		}
		if nsrc != 1 {
			return nil, errors.New("keys_missing")
		}
		var err error
		switch {
		case r.JWKS != nil:
			reg.Keys, err = keys.NewStatic(r.JWKS)
		default:
			opt := keys.RemoteOptions{Issuer: reg.Issuer, HTTPClient: client, Now: now,
				RefreshInterval: secs(vr.KeyCacheTTL), MinRefetchInterval: secs(vr.KeyRefetchInterval), MaxStale: 100 * 365 * 24 * time.Hour}
			if r.JWKSURI != nil {
				opt.JWKSURI = *r.JWKSURI
			} else {
				opt.Discovery, opt.DiscoveryKind = true, *r.Discovery
			}
			reg.Keys, err = keys.NewRemote(opt)
		}
		if err != nil {
			return nil, fmt.Errorf("keys_missing: %w", err)
		}
		if r.Policy == nil {
			return nil, errors.New("policy_missing")
		}
		p := r.Policy
		b.pols[r.ID] = p
		rule := policy.Rule{Name: "p-" + r.ID, Registration: r.ID, Backend: "b",
			Scopes: policy.Scopes{Allowed: p.Scopes}}
		if p.DefaultScope != nil {
			rule.Scopes.Default = wag.SplitScope(*p.DefaultScope)
		}
		rule.Match = policy.Match{Subject: p.Subjects, Claims: p.Claims}
		if p.SubjectPrefix != nil {
			rule.Match.SubPrefix = []string{*p.SubjectPrefix}
		}
		if p.Subjects != nil && len(p.Subjects) == 0 {
			return nil, errors.New("policy_invalid: empty subjects")
		}
		// Claims on iss, aud or the tenant pin do not narrow below the issuer.
		narrow := len(p.Subjects) > 0 || (p.SubjectPrefix != nil && *p.SubjectPrefix != "")
		for name := range p.Claims {
			if name != "iss" && name != "aud" && (r.Tenant == nil || name != r.Tenant.Claim) {
				narrow = true
			}
		}
		if reg.Profile == wag.ProfileClaudeTag && !narrow {
			rule.Match = policy.Match{AllAgents: true} // the profile supplies the subject rule
		} else if !narrow {
			return nil, errors.New("policy_issuer_only")
		}
		rule.Resources = p.Resources
		if rule.Resources == nil {
			rule.Resources = []string{anyResource}
		}
		regs = append(regs, reg)
		rules = append(rules, rule)
		names[r.ID] = true
	}
	opt := wag.Options{Audiences: []string{vr.Issuer}, ClockSkew: secs(vr.ClockSkew), Now: now}
	if opt.ClockSkew == 0 {
		opt.ClockSkew = time.Nanosecond // wag.Options treats 0 as "default"
	}
	if vr.TokenEndpoint != nil {
		opt.Audiences = append(opt.Audiences, *vr.TokenEndpoint)
	}
	if c.ReplayStore == "failing" {
		opt.Replay = failingStore{}
	} else {
		m := replay.NewMemory(0)
		m.SetClock(now)
		opt.Replay = m
	}
	if b.v, err = wag.New(regs, opt); err != nil {
		return nil, err
	}
	if b.eng, err = policy.New(rules, names, map[string]bool{"b": true}, time.Hour); err != nil {
		return nil, err
	}
	return b, nil
}

// decide runs policy steps 15-17 for a validated grant.
func (b *built) decide(g *wag.Grant, s *step) (*policy.Decision, error) {
	res := s.Request.Resource
	p := b.pols[g.Registration]
	if res == "" && b.reqRes {
		return nil, &wag.Error{Code: wag.CodeInvalidTarget, Reason: wag.ReasonResourceMissing}
	}
	switch {
	case p.Resources == nil:
		res = anyResource
	case res == "":
		res = p.Resources[0] // absent resource is allowed when not required
	}
	scope, present := "", false
	if s.Request.Scope != nil {
		scope = *s.Request.Scope
		present = len(wag.SplitScope(scope)) > 0
	}
	return b.eng.Decide(g, res, scope, present)
}

// gatewayRules are vector cases where wag-gateway deliberately keeps a
// stricter rule than the shared contract, with the refusal it gives instead.
// oauth-wag removed these limits from its library (its design.md D15); the
// gateway keeps them as its own policy: they bound what reaches its logs and
// replay store.
var gatewayRules = map[string]string{
	"long-sub-and-jti": "claim_invalid", // sub at most 1024 bytes, jti at most 256
}

func isCategory(s string) bool {
	for _, r := range s {
		if (r < 'a' || r > 'z') && r != '_' {
			return false
		}
	}
	return strings.HasSuffix(s, "_invalid") || strings.HasSuffix(s, "_missing") || strings.HasSuffix(s, "_required") ||
		strings.HasSuffix(s, "_forbidden") || strings.HasSuffix(s, "_ambiguous")
}

func TestVectors(t *testing.T) {
	f := load(t)
	pass := 0
	for i := range f.Cases {
		c := &f.Cases[i]
		t.Run(c.ID, func(t *testing.T) {
			b, err := build(c)
			if c.ConfigError != "" {
				if err == nil {
					t.Fatalf("configuration accepted; want %s", c.ConfigError)
				}
				// The harness's own checks name the category as a prefix;
				// wag.New's errors are free text and can't be compared.
				if cat, _, _ := strings.Cut(err.Error(), ":"); isCategory(cat) && cat != c.ConfigError {
					t.Fatalf("configuration refused as %s; want %s (%v)", cat, c.ConfigError, err)
				}
				pass++
				return
			}
			if err != nil {
				t.Fatalf("build: %v", err)
			}
			for si := range c.Steps {
				s := &c.Steps[si]
				sec, frac := math.Modf(s.Now)
				*b.clock = time.Unix(int64(sec), int64(frac*1e9))
				g, err := b.v.Check(context.Background(), s.Request.Assertion)
				var dec *policy.Decision
				if err == nil {
					dec, err = b.decide(g, s)
				}
				if err == nil {
					err = b.v.Consume(context.Background(), g)
				}
				if want, ok := gatewayRules[c.ID]; ok && s.Expect.OK {
					if we := wag.AsError(err); err == nil || string(we.Reason) != want {
						t.Fatalf("step %d: gateway rule: got %v; want %s", si, err, want)
					}
					t.Logf("gateway rule: refused with %s where the contract accepts", want)
					continue
				}
				if !s.Expect.OK {
					if err == nil {
						t.Fatalf("step %d: accepted; want %s/%s", si, s.Expect.Error, s.Expect.Reason)
					}
					we := wag.AsError(err)
					if string(we.Reason) != s.Expect.Reason || we.Code != s.Expect.Error {
						t.Fatalf("step %d: got %s/%s (%v); want %s/%s", si, we.Code, we.Reason, err, s.Expect.Error, s.Expect.Reason)
					}
					continue
				}
				if err != nil {
					t.Fatalf("step %d: refused: %v", si, err)
				}
				if a := s.Expect.Agent; a != nil {
					tenant := ""
					if a.Tenant != nil {
						tenant = *a.Tenant
					}
					if g.Agent != (wag.AgentKey{Issuer: a.Issuer, Tenant: tenant, Subject: a.Subject}) {
						t.Fatalf("step %d: agent %+v; want %+v", si, g.Agent, a)
					}
				}
				if s.Expect.Scope != nil && strings.Join(dec.Scopes, " ") != *s.Expect.Scope {
					t.Fatalf("step %d: scope %q; want %q", si, strings.Join(dec.Scopes, " "), *s.Expect.Scope)
				}
				for k, want := range s.Expect.Claims {
					if got, ok := g.Claims[k]; !ok || !jsonEqual(got, want) {
						t.Fatalf("step %d: claim %s = %s; want %s", si, k, got, want)
					}
				}
			}
			for u, n := range c.ExpectFetches {
				if got := b.fake.counts[u]; got != n {
					t.Fatalf("fetches of %s: %d; want %d", u, got, n)
				}
			}
			pass++
		})
	}
	t.Logf("%d of %d vector cases pass", pass, len(f.Cases))
}

func jsonEqual(a, b json.RawMessage) bool {
	var x, y any
	_ = json.Unmarshal(a, &x)
	_ = json.Unmarshal(b, &y)
	xb, _ := json.Marshal(x)
	yb, _ := json.Marshal(y)
	return bytes.Equal(xb, yb)
}
