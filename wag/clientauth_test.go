package wag_test

import (
	"context"
	"testing"
	"time"

	"github.com/cB-Sigma/wag-gateway/replay"
	"github.com/cB-Sigma/wag-gateway/wag"
)

func TestVerifyClientAssertion(t *testing.T) {
	const cid = "https://client.example.com"
	cl := newIssuer(t, cid)
	now := time.Unix(1_800_000_000, 0)
	cl.Now = func() time.Time { return now }
	mem := replay.NewMemory(0)
	mem.SetClock(func() time.Time { return now })
	ck := wag.ClientKeys{Keys: staticKeys(t, cl), Algorithms: []string{"ES256", "EdDSA"}}
	opt := wag.ClientAssertionOptions{Audiences: []string{asIssuer}, Replay: mem, Now: func() time.Time { return now }}
	verify := func(tok string) error {
		return wag.VerifyClientAssertion(context.Background(), tok, cid, ck, opt)
	}
	mint := func(header, over map[string]any) string {
		h := cl.Header()
		h["typ"] = "client-authentication+jwt"
		for k, v := range header {
			if v == nil {
				delete(h, k)
			} else {
				h[k] = v
			}
		}
		c := map[string]any{"iss": cid, "sub": cid, "aud": asIssuer, "exp": now.Add(time.Minute).Unix(), "jti": "j" + time.Now().String()}
		for k, v := range over {
			if v == nil {
				delete(c, k)
			} else {
				c[k] = v
			}
		}
		tok, err := cl.Sign(h, c)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	if err := verify(mint(nil, map[string]any{"aud": []string{asIssuer}})); err != nil {
		t.Fatalf("one-member array: %v", err)
	}
	two := opt
	two.Audiences = []string{asIssuer, tokenURL}
	if err := wag.VerifyClientAssertion(context.Background(), mint(nil, map[string]any{"aud": tokenURL}), cid, ck, two); err == nil {
		t.Fatal("several configured audiences accepted")
	}
	good := mint(nil, nil)
	if err := verify(good); err != nil {
		t.Fatal(err)
	}
	if err := verify(good); err == nil {
		t.Fatal("replayed client assertion accepted")
	}
	for _, typ := range []any{nil, "JWT", "application/client-authentication+jwt"} {
		if err := verify(mint(map[string]any{"typ": typ}, nil)); err != nil {
			t.Fatalf("typ %v: %v", typ, err)
		}
	}
	for name, tc := range map[string]struct{ h, c map[string]any }{
		"WAG typ":            {map[string]any{"typ": "oauth-wag+jwt"}, nil},
		"ID-JAG typ":         {map[string]any{"typ": "oauth-id-jag+jwt"}, nil},
		"access token typ":   {map[string]any{"typ": "at+jwt"}, nil},
		"sub differs":        {nil, map[string]any{"sub": "other"}},
		"iss differs":        {nil, map[string]any{"iss": "other"}},
		"two audiences":      {nil, map[string]any{"aud": []string{asIssuer, tokenURL}}},
		"duplicate audience": {nil, map[string]any{"aud": []string{asIssuer, asIssuer}}},
		"token endpoint":     {nil, map[string]any{"aud": tokenURL}},
		"no jti":             {nil, map[string]any{"jti": nil}},
		"no exp":             {nil, map[string]any{"exp": nil}},
		"expired":            {nil, map[string]any{"exp": now.Add(-time.Minute).Unix()}},
		"exp too far":        {nil, map[string]any{"exp": now.Add(time.Hour).Unix()}},
		"iat in the future":  {nil, map[string]any{"iat": now.Add(time.Minute).Unix()}},
		"nbf in the future":  {nil, map[string]any{"nbf": now.Add(time.Minute).Unix()}},
		"long lifetime":      {nil, map[string]any{"iat": now.Add(-time.Hour).Unix()}},
		"crit":               {map[string]any{"crit": []string{"x"}}, nil},
		"alg none":           {map[string]any{"alg": "none"}, nil},
		"HS256 confusion":    {map[string]any{"alg": "HS256"}, nil},
		"unknown kid":        {map[string]any{"kid": "nope"}, nil},
	} {
		err := verify(mint(tc.h, tc.c))
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if we := wag.AsError(err); we.Code != wag.CodeInvalidClient {
			t.Errorf("%s: %s, want invalid_client", name, we.Code)
		}
	}
	// Another client's id with this client's key.
	if err := wag.VerifyClientAssertion(context.Background(), mint(nil, nil), "other", ck, opt); err == nil {
		t.Fatal("assertion accepted for another client id")
	}
}
