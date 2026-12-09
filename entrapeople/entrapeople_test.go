package entrapeople

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/cB-Sigma/wag-gateway/wag"
	"github.com/cB-Sigma/wag-gateway/wag/keys"
)

const (
	tid   = "11111111-2222-3333-4444-555555555555"
	app   = "aaaaaaaa-0000-0000-0000-000000000001"
	azp   = "bbbbbbbb-0000-0000-0000-000000000002"
	oid   = "0a0a0a0a-0000-0000-0000-00000000a11c"
	iss   = "https://login.microsoftonline.com/" + tid + "/v2.0"
	kid   = "k1"
	other = "99999999-2222-3333-4444-555555555555"
)

type fixture struct {
	t   *testing.T
	key *rsa.PrivateKey
	v   *Verifier
	now time.Time
}

func newFixture(t *testing.T, mod func(*Tenant)) *fixture {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwk := jose.JSONWebKey{Key: &k.PublicKey, KeyID: kid, Use: "sig"}
	b, _ := jwk.MarshalJSON()
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	doc, _ := json.Marshal(map[string]any{"keys": []any{m}})
	src, err := keys.NewStatic(doc)
	if err != nil {
		t.Fatal(err)
	}
	tn := &Tenant{Name: "contoso", TenantID: tid, Issuer: iss, AppID: app, Keys: src,
		Clients: map[string]Binding{azp: {ClientID: "desk", MinAzpACR: 1}}}
	if mod != nil {
		mod(tn)
	}
	now := time.Unix(1_800_000_000, 0)
	v, err := New([]*Tenant{tn}, Options{ClockSkew: 10 * time.Second, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{t: t, key: k, v: v, now: now}
}

func (f *fixture) claims(over map[string]any) map[string]any {
	c := map[string]any{"aud": app, "iss": iss, "iat": f.now.Unix(), "nbf": f.now.Unix(), "exp": f.now.Add(time.Hour).Unix(),
		"azp": azp, "azpacr": "1", "oid": oid, "sub": "pairwise", "tid": tid, "scp": "access_as_user", "ver": "2.0",
		"acct": 0, "uti": "u1"}
	for k, v := range over {
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
	}
	return c
}

func (f *fixture) sign(c map[string]any, hdr map[string]any, key *rsa.PrivateKey) string {
	f.t.Helper()
	if key == nil {
		key = f.key
	}
	opts := (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", kid)
	for k, v := range hdr {
		opts = opts.WithHeader(jose.HeaderKey(k), v)
	}
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, opts)
	if err != nil {
		f.t.Fatal(err)
	}
	b, _ := json.Marshal(c)
	o, err := s.Sign(b)
	if err != nil {
		f.t.Fatal(err)
	}
	tok, _ := o.CompactSerialize()
	return tok
}

func (f *fixture) tok(over map[string]any) string { return f.sign(f.claims(over), nil, nil) }

func TestVerifyAccepts(t *testing.T) {
	f := newFixture(t, nil)
	r, err := f.v.Verify(context.Background(), f.tok(map[string]any{"email": "a@contoso.example", "xms_edov": true}))
	if err != nil {
		t.Fatal(err)
	}
	if r.Tenant.Name != "contoso" || r.TID != tid || r.OID != oid || r.Azp != azp || r.AzpACR != "1" || r.Guest ||
		r.Scopes[0] != "access_as_user" || r.UTIHash == "" || r.Email != "" || !r.Expiry.Equal(f.now.Add(time.Hour)) {
		t.Fatalf("%+v", r)
	}
	// exp - iat may reach 24h plus the clock skew.
	if _, err := f.v.Verify(context.Background(), f.tok(map[string]any{"iat": f.now.Unix(), "exp": f.now.Add(24*time.Hour + 9*time.Second).Unix()})); err != nil {
		t.Fatal(err)
	}
	if _, err := f.v.Verify(context.Background(), f.tok(map[string]any{"iat": f.now.Unix(), "exp": f.now.Add(24*time.Hour + 11*time.Second).Unix()})); err == nil {
		t.Fatal("24h + more than the skew accepted")
	}
	// acct as a string, aud as a one-member array.
	if _, err := f.v.Verify(context.Background(), f.tok(map[string]any{"acct": "0", "aud": []string{app}})); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyRefuses(t *testing.T) {
	f := newFixture(t, func(tn *Tenant) { tn.RequiredScopes = []string{"access_as_user"} })
	otherKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	now := f.now
	for name, tc := range map[string]struct {
		tok    string
		reason wag.Reason
	}{
		"other key":              {f.sign(f.claims(nil), nil, otherKey), wag.ReasonSignatureInvalid},
		"unknown kid":            {f.sign(f.claims(nil), map[string]any{"kid": "nope"}, nil), wag.ReasonKeyNotFound},
		"jwk header":             {f.sign(f.claims(nil), map[string]any{"jwk": map[string]any{"kty": "RSA"}}, nil), wag.ReasonMalformed},
		"x5c header":             {f.sign(f.claims(nil), map[string]any{"x5c": []string{"x"}}, nil), wag.ReasonMalformed},
		"typ at+jwt":             {f.sign(f.claims(nil), map[string]any{"typ": "at+jwt"}, nil), wag.ReasonMalformed},
		"unknown issuer":         {f.tok(map[string]any{"iss": "https://sts.windows.net/" + tid + "/"}), wag.ReasonIssuerUnknown},
		"v1":                     {f.tok(map[string]any{"ver": "1.0"}), ReasonVersion},
		"no ver":                 {f.tok(map[string]any{"ver": nil}), ReasonVersion},
		"other tid":              {f.tok(map[string]any{"tid": other}), wag.ReasonTenantUnknown},
		"nonce":                  {f.tok(map[string]any{"nonce": "n"}), ReasonIDToken},
		"at_hash":                {f.tok(map[string]any{"at_hash": "h"}), ReasonIDToken},
		"aud app id uri":         {f.tok(map[string]any{"aud": "api://" + app}), ReasonNotForThis},
		"aud two members":        {f.tok(map[string]any{"aud": []string{app, azp}}), ReasonNotForThis},
		"expired":                {f.tok(map[string]any{"exp": now.Add(-time.Minute).Unix()}), wag.ReasonExpired},
		"no exp":                 {f.tok(map[string]any{"exp": nil}), wag.ReasonClaimMissing},
		"nbf in future":          {f.tok(map[string]any{"nbf": now.Add(time.Minute).Unix()}), wag.ReasonNotYetValid},
		"iat in future":          {f.tok(map[string]any{"iat": now.Add(time.Minute).Unix()}), wag.ReasonClaimInvalid},
		"no iat":                 {f.tok(map[string]any{"iat": nil}), wag.ReasonClaimInvalid},
		"lifetime over 24h":      {f.tok(map[string]any{"iat": now.Add(-time.Hour).Unix(), "exp": now.Add(24 * time.Hour).Unix()}), wag.ReasonLifetimeExceeded},
		"idtyp app":              {f.tok(map[string]any{"idtyp": "app"}), ReasonAppOnly},
		"roles without scp":      {f.tok(map[string]any{"scp": nil, "roles": []string{"r"}}), ReasonAppOnly},
		"empty scp":              {f.tok(map[string]any{"scp": " "}), ReasonAppOnly},
		"scp without the scope":  {f.tok(map[string]any{"scp": "User.Read"}), wag.ReasonScopeNotAllowed},
		"oid equals sub":         {f.tok(map[string]any{"sub": oid}), ReasonAppOnly},
		"oid not a guid":         {f.tok(map[string]any{"oid": "alice"}), ReasonAppOnly},
		"azp equals aud":         {f.tok(map[string]any{"azp": app}), ReasonIDToken},
		"no azp":                 {f.tok(map[string]any{"azp": nil}), ReasonIDToken},
		"guest":                  {f.tok(map[string]any{"acct": 1}), ReasonGuest},
		"no acct":                {f.tok(map[string]any{"acct": nil}), ReasonGuest},
		"acct 2":                 {f.tok(map[string]any{"acct": 2}), ReasonGuest},
		"not a jws":              {"a.b", wag.ReasonMalformed},
		"padding":                {f.tok(nil) + "=", wag.ReasonMalformed},
		"too large":              {strings.Repeat("a", MaxTokenBytes+1), wag.ReasonMalformed},
		"duplicate claim member": {dupClaims(f), wag.ReasonMalformed},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := f.v.Verify(context.Background(), tc.tok)
			var we *wag.Error
			if !errors.As(err, &we) || we.Reason != tc.reason || we.Code != wag.CodeInvalidGrant {
				t.Fatalf("got %v; want %s", err, tc.reason)
			}
		})
	}
}

// dupClaims signs a payload that names oid twice.
func dupClaims(f *fixture) string {
	tok := f.tok(nil)
	parts := strings.Split(tok, ".")
	p, _ := base64.RawURLEncoding.DecodeString(parts[1])
	p = append(p[:len(p)-1], []byte(`,"oid":"`+oid+`"}`)...)
	return parts[0] + "." + base64.RawURLEncoding.EncodeToString(p) + "." + parts[2]
}

func TestVerifyKeyUse(t *testing.T) {
	// A key source that returns an encryption key (keys.ParseJWKS already
	// drops those; the verifier checks again).
	f := newFixture(t, nil)
	f.v.byName["contoso"].Keys = fixed{{Key: &f.key.PublicKey, KeyID: kid, Use: "enc"}}
	_, err := f.v.Verify(context.Background(), f.tok(nil))
	var we *wag.Error
	if !errors.As(err, &we) || we.Reason != wag.ReasonKeyNotFound {
		t.Fatalf("an enc key was used: %v", err)
	}
	f.v.byName["contoso"].Keys = fixed{{Key: &f.key.PublicKey, KeyID: kid}}
	if _, err := f.v.Verify(context.Background(), f.tok(nil)); err != nil {
		t.Fatal(err)
	}
}

type fixed []jose.JSONWebKey

func (k fixed) Keys(context.Context, string) ([]jose.JSONWebKey, error) { return k, nil }

func TestVerifyGuestsAndEmail(t *testing.T) {
	f := newFixture(t, func(tn *Tenant) { tn.AllowGuests, tn.TrustEmail = true, true })
	email := map[string]any{"email": "a@contoso.example", "xms_edov": true}
	r, err := f.v.Verify(context.Background(), f.tok(email))
	if err != nil || r.Guest || !r.EmailVerified || r.Email != "a@contoso.example" {
		t.Fatalf("member: %v %+v", err, r)
	}
	for _, acct := range []any{1, nil} {
		over := map[string]any{"email": "a@contoso.example", "xms_edov": true, "acct": acct}
		r, err := f.v.Verify(context.Background(), f.tok(over))
		if err != nil || !r.Guest || r.EmailVerified || r.Email != "" {
			t.Fatalf("guest acct %v: %v %+v", acct, err, r)
		}
	}
	for _, edov := range []any{nil, false, "true", 1} {
		r, err := f.v.Verify(context.Background(), f.tok(map[string]any{"email": "a@contoso.example", "xms_edov": edov}))
		if err != nil || r.EmailVerified {
			t.Fatalf("xms_edov %v: %v %+v", edov, err, r)
		}
	}
}

func TestVerifyKeysUnavailable(t *testing.T) {
	f := newFixture(t, nil)
	f.v.byName["contoso"].Keys = failing{}
	_, err := f.v.Verify(context.Background(), f.tok(nil))
	var we *wag.Error
	if !errors.As(err, &we) || we.Code != wag.CodeTemporarilyUnavailable {
		t.Fatal(err)
	}
}

type failing struct{}

func (failing) Keys(context.Context, string) ([]jose.JSONWebKey, error) {
	return nil, errors.New("down")
}

func TestNewRefuses(t *testing.T) {
	src, _ := keys.NewStatic([]byte(`{"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}`))
	ok := func() *Tenant {
		return &Tenant{Name: "c", TenantID: tid, Issuer: iss, AppID: app, Keys: src, Clients: map[string]Binding{azp: {ClientID: "desk", MinAzpACR: 1}}}
	}
	for name, mod := range map[string]func(*Tenant){
		"consumer tenant":   func(t *Tenant) { t.TenantID = ConsumerTenant },
		"upper-case app id": func(t *Tenant) { t.AppID = strings.ToUpper(app) },
		"app id not guid":   func(t *Tenant) { t.AppID = "api://gw" },
		"no clients":        func(t *Tenant) { t.Clients = nil },
		"azp is app":        func(t *Tenant) { t.Clients = map[string]Binding{app: {ClientID: "desk"}} },
		"min azpacr 3":      func(t *Tenant) { t.Clients = map[string]Binding{azp: {ClientID: "desk", MinAzpACR: 3}} },
		"issuer of other":   func(t *Tenant) { t.Issuer = "https://login.microsoftonline.com/" + other + "/v2.0" },
		"no keys":           func(t *Tenant) { t.Keys = nil },
		"empty binding id":  func(t *Tenant) { t.Clients = map[string]Binding{azp: {}} },
	} {
		tn := ok()
		mod(tn)
		if _, err := New([]*Tenant{tn}, Options{}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := New([]*Tenant{ok()}, Options{}); err != nil {
		t.Fatal(err)
	}
}
