package wag_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/cB-Sigma/wag-gateway/mockissuer"
	"github.com/cB-Sigma/wag-gateway/replay"
	"github.com/cB-Sigma/wag-gateway/wag"
)

const (
	idpURL   = "https://idp.example.com"
	clientID = "client-1"
	resource = "https://mcp.example.com/mcp"
)

type idjagFixture struct {
	t   *testing.T
	idp *mockissuer.Issuer
	v   *wag.IDJAGValidator
	now time.Time
}

func newIDJAGFixture(t *testing.T, policy *wag.IDJAGPolicy, mutate func(*wag.IDJAGRegistration)) *idjagFixture {
	t.Helper()
	f := &idjagFixture{t: t, idp: newIssuer(t, idpURL), now: time.Unix(1_800_000_000, 0)}
	f.idp.Now = func() time.Time { return f.now }
	mem := replay.NewMemory(0)
	mem.SetClock(func() time.Time { return f.now })
	reg := wag.IDJAGRegistration{Name: "corp", Issuer: idpURL, Keys: staticKeys(t, f.idp), Algorithms: []string{"ES256", "EdDSA"}}
	if policy != nil {
		reg.Policy = *policy
	}
	if mutate != nil {
		mutate(&reg)
	}
	v, err := wag.NewIDJAG([]wag.IDJAGRegistration{reg}, wag.IDJAGOptions{Issuer: asIssuer, Resources: []string{resource},
		Replay: mem, Now: func() time.Time { return f.now }})
	if err != nil {
		t.Fatal(err)
	}
	f.v = v
	return f
}

func (f *idjagFixture) grant(overrides map[string]any) string {
	f.t.Helper()
	h := f.idp.Header()
	h["typ"] = wag.TypIDJAG
	c := map[string]any{"iss": idpURL, "sub": "user-1", "aud": asIssuer, "client_id": clientID,
		"iat": f.now.Unix(), "exp": f.now.Add(time.Minute).Unix(), "jti": "j-" + f.now.String()}
	for k, v := range overrides {
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
	}
	tok, err := f.idp.Sign(h, c)
	if err != nil {
		f.t.Fatal(err)
	}
	return tok
}

func (f *idjagFixture) check(assertion string, scope *string) (*wag.IDJAGResult, error) {
	id := clientID
	return f.v.Check(context.Background(), assertion, wag.IDJAGRequest{ClientID: &id, Scope: scope})
}

func TestIDJAGPolicyIsCopied(t *testing.T) {
	prefix := "user-"
	p := &wag.IDJAGPolicy{Claims: map[string][]string{"dept": {"eng"}}, SubjectPrefix: &prefix}
	f := newIDJAGFixture(t, p, nil)
	// The caller changes its configuration after construction.
	delete(p.Claims, "dept")
	prefix = ""
	if _, err := f.check(f.grant(nil), nil); err == nil {
		t.Fatal("a grant without dept was accepted after the caller changed its policy map")
	}
	if _, err := f.check(f.grant(map[string]any{"dept": "eng", "sub": "other"}), nil); err == nil {
		t.Fatal("subject prefix was changed through the caller's pointer")
	}
	if _, err := f.check(f.grant(map[string]any{"dept": "eng"}), nil); err != nil {
		t.Fatal(err)
	}
}

func TestIDJAGClaimLimits(t *testing.T) {
	f := newIDJAGFixture(t, nil, nil)
	for name, over := range map[string]map[string]any{
		"long sub":     {"sub": strings.Repeat("s", 1025)},
		"long jti":     {"jti": strings.Repeat("j", 257)},
		"tab in scope": {"scope": "read\tadmin"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := f.check(f.grant(over), nil)
			wantReason(t, err, wag.CodeInvalidGrant, wag.ReasonClaimInvalid)
		})
	}
	bad := "read\tadmin"
	_, err := f.check(f.grant(map[string]any{"scope": "read admin"}), &bad)
	wantReason(t, err, wag.CodeInvalidScope, wag.ReasonScopeNotAllowed)
	if we := wag.AsError(err); we.Actor != wag.ActorClient || !strings.Contains(we.ErrorDescription(), "client must correct") {
		t.Fatalf("actor %q, description %q", we.Actor, we.ErrorDescription())
	}
}

func TestIDJAGErrorDescriptionNamesTheIdP(t *testing.T) {
	f := newIDJAGFixture(t, nil, nil)
	_, err := f.check(f.grant(map[string]any{"aud": "https://elsewhere.example.com"}), nil)
	if d := wag.AsError(err).ErrorDescription(); !strings.Contains(d, "identity provider must correct") {
		t.Fatalf("description %q", d)
	}
}

func TestIDJAGConfigErrors(t *testing.T) {
	ks := staticKeys(t, newIssuer(t, idpURL))
	for name, tc := range map[string]struct {
		regs []wag.IDJAGRegistration
		opt  wag.IDJAGOptions
		want string
	}{
		"email_verified policy": {
			regs: []wag.IDJAGRegistration{{Name: "a", Issuer: idpURL, Keys: ks, TrustEmail: true,
				Policy: wag.IDJAGPolicy{Claims: map[string][]string{"email_verified": {"true"}}}}},
			opt: wag.IDJAGOptions{Issuer: asIssuer, Resources: []string{resource}, MultiUse: true}, want: "policy_invalid",
		},
		// Registration problems are reported before verifier problems.
		"tenant before verifier": {
			regs: []wag.IDJAGRegistration{{Name: "a", Issuer: idpURL, Keys: ks, MultiTenant: true}},
			opt:  wag.IDJAGOptions{Issuer: asIssuer, MultiUse: true}, want: "tenant_required",
		},
		"tenant before name": {
			regs: []wag.IDJAGRegistration{{Issuer: idpURL, Keys: ks, MultiTenant: true}},
			opt:  wag.IDJAGOptions{Issuer: asIssuer, Resources: []string{resource}, MultiUse: true}, want: "tenant_required",
		},
		"verifier last": {
			regs: []wag.IDJAGRegistration{{Name: "a", Issuer: idpURL, Keys: ks}},
			opt:  wag.IDJAGOptions{Issuer: asIssuer, MultiUse: true}, want: "verifier_invalid",
		},
		"issuer before name": {
			regs: []wag.IDJAGRegistration{{Issuer: "http://idp.example.com", Keys: ks}},
			opt:  wag.IDJAGOptions{Issuer: asIssuer, Resources: []string{resource}, MultiUse: true}, want: "issuer_invalid",
		},
		"invalid before ambiguous": {
			regs: []wag.IDJAGRegistration{{Name: "a", Issuer: idpURL, Keys: ks}, {Name: "b", Issuer: idpURL, Keys: ks},
				{Name: "c", Issuer: "http://x.example.com", Keys: ks}},
			opt: wag.IDJAGOptions{Issuer: asIssuer, Resources: []string{resource}, MultiUse: true}, want: "issuer_invalid",
		},
		"verifier issuer": {
			regs: []wag.IDJAGRegistration{{Name: "a", Issuer: idpURL, Keys: ks}},
			opt:  wag.IDJAGOptions{Issuer: "http://as.example.com", Resources: []string{resource}, MultiUse: true}, want: "issuer_invalid",
		},
		"negative verifier lifetime": {
			regs: []wag.IDJAGRegistration{{Name: "a", Issuer: idpURL, Keys: ks}},
			opt:  wag.IDJAGOptions{Issuer: asIssuer, Resources: []string{resource}, MultiUse: true, MaxAssertionLifetime: -1}, want: "verifier_invalid",
		},
		"bad default scope": {
			regs: []wag.IDJAGRegistration{{Name: "a", Issuer: idpURL, Keys: ks, Policy: wag.IDJAGPolicy{DefaultScope: ptr("a\tb")}}},
			opt:  wag.IDJAGOptions{Issuer: asIssuer, Resources: []string{resource}, MultiUse: true}, want: "policy_invalid",
		},
	} {
		_, err := wag.NewIDJAG(tc.regs, tc.opt)
		if err == nil || !strings.HasPrefix(err.Error(), tc.want+":") {
			t.Errorf("%s: %v; want %s", name, err, tc.want)
		}
	}
}

func TestIDJAGReplayKeyFixedAtCheck(t *testing.T) {
	f := newIDJAGFixture(t, nil, nil)
	r, err := f.check(f.grant(nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.v.Consume(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	r.User.Tenant, r.User.Issuer = "x", "https://other.example.com" // a caller normalising the user
	if err := f.v.Consume(context.Background(), r); wag.AsError(err).Reason != wag.ReasonReplay {
		t.Fatalf("second consume after changing User: %v", err)
	}
	if err := f.v.Consume(context.Background(), &wag.IDJAGResult{}); err == nil {
		t.Fatal("a result not from Check was consumed")
	}
}

func ptr[T any](v T) *T { return &v }
