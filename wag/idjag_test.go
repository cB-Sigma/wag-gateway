package wag_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/cB-Sigma/oauth-wag/go/idjag"

	"github.com/cB-Sigma/wag-gateway/replay"
	"github.com/cB-Sigma/wag-gateway/wag"
)

// The verifier is oauth-wag's go/idjag (tested there against the shared
// vectors); these tests cover what the gateway adds: the keys and replay
// store it passes in, and FromIDJAG.
func TestFromIDJAG(t *testing.T) {
	const idpURL, clientID, resource = "https://idp.example.com", "client-1", "https://mcp.example.com/mcp"
	idp := newIssuer(t, idpURL)
	now := time.Unix(1_800_000_000, 0)
	idp.Now = func() time.Time { return now }
	mem := replay.NewMemory(0)
	mem.SetClock(func() time.Time { return now })
	v, err := idjag.New(idjag.Options{Issuer: asIssuer, Resources: []string{resource}, Replay: mem,
		ClockSkew: wag.DefaultClockSkew, MaxLifetime: wag.DefaultIDJAGMaxLifetime, Now: func() time.Time { return now }},
		[]idjag.Registration{{ID: "corp", Issuer: idpURL, Keys: staticKeys(t, idp), Algorithms: []string{"ES256", "EdDSA"},
			Policy: &idjag.Policy{}}})
	if err != nil {
		t.Fatal(err)
	}
	grant := func(aud string) string {
		h := idp.Header()
		h["typ"] = wag.TypIDJAG
		tok, err := idp.Sign(h, map[string]any{"iss": idpURL, "sub": "user-1", "aud": aud, "client_id": clientID,
			"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": "j-" + aud})
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	id := clientID
	req := idjag.Request{ClientID: &id}

	// A refusal becomes a *wag.Error worded for the identity provider.
	_, err = v.Check(context.Background(), grant("https://elsewhere.example.com"), req)
	e := wag.AsError(wag.FromIDJAG(err))
	if e.Code != wag.CodeInvalidGrant || e.Reason != wag.ReasonAudMismatch ||
		!strings.Contains(e.ErrorDescription(), "identity provider must correct") {
		t.Fatalf("%+v %q", e, e.ErrorDescription())
	}

	// Our replay store and key sources work with it; a replay is converted too.
	res, err := v.Check(context.Background(), grant(asIssuer), req)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Consume(context.Background(), res); err != nil {
		t.Fatal(err)
	}
	res, _ = v.Check(context.Background(), grant(asIssuer), req)
	if e := wag.AsError(wag.FromIDJAG(v.Consume(context.Background(), res))); e.Reason != wag.ReasonReplay {
		t.Fatalf("replay: %+v", e)
	}

	// Other errors pass through.
	plain := errors.New("x")
	if !errors.Is(wag.FromIDJAG(plain), plain) || wag.FromIDJAG(nil) != nil {
		t.Fatal("non-refusal changed")
	}
}
