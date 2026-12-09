package vectors

// Runs oauth-wag's ID-JAG vectors (testdata/idjag.json, see SOURCE-idjag)
// against oauth-wag's go/idjag as this module uses it (its configuration
// reader, this module's replay store and error conversion), plus this
// module's dispatch on typ and metadata profiles.

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cB-Sigma/oauth-wag/go/config"
	"github.com/cB-Sigma/oauth-wag/go/idjag"

	"github.com/cB-Sigma/wag-gateway/replay"
	"github.com/cB-Sigma/wag-gateway/wag"
)

type idjagFile struct {
	Cases    []idjagCase `json:"cases"`
	Dispatch []struct {
		ID        string `json:"id"`
		Assertion string `json:"assertion"`
		Expect    string `json:"expect"`
	} `json:"dispatch"`
	Sign     []json.RawMessage `json:"sign"`
	Metadata []struct {
		ID    string `json:"id"`
		Input struct {
			Issuer        string         `json:"issuer"`
			TokenEndpoint string         `json:"token_endpoint"`
			Profiles      []string       `json:"profiles"`
			CIMD          bool           `json:"cimd"`
			Base          map[string]any `json:"base"`
		} `json:"input"`
		Expect map[string]json.RawMessage `json:"expect"`
	} `json:"metadata"`
}

type idjagCase struct {
	ID            string                `json:"id"`
	Verifier      json.RawMessage       `json:"verifier"`
	Registrations []json.RawMessage     `json:"registrations"`
	HTTP          map[string][]fakeResp `json:"http"`
	ReplayStore   string                `json:"replay_store"`
	ConfigError   string                `json:"expect_config_error"`
	Steps         []struct {
		Now     float64 `json:"now"`
		Request struct {
			Assertion  string  `json:"assertion"`
			ClientID   *string `json:"client_id"`
			Resource   *string `json:"resource"`
			Scope      *string `json:"scope"`
			ActorToken bool    `json:"actor_token"`
			DPoP       bool    `json:"dpop"`
		} `json:"request"`
		Expect struct {
			OK     bool   `json:"ok"`
			Error  string `json:"error"`
			Reason string `json:"reason"`
			User   *struct {
				Issuer  string  `json:"issuer"`
				Tenant  *string `json:"tenant"`
				Subject string  `json:"subject"`
			} `json:"user"`
			ClientID      *string                    `json:"client_id"`
			Scope         *string                    `json:"scope"`
			Resources     []string                   `json:"resources"`
			Email         *string                    `json:"email"`
			EmailVerified *bool                      `json:"email_verified"`
			AudSub        *string                    `json:"aud_sub"`
			Claims        map[string]json.RawMessage `json:"claims"`
		} `json:"expect"`
	} `json:"steps"`
}

type idjagBuilt struct {
	v     *idjag.Verifier
	clock *time.Time
	fake  *fakeHTTP
}

// buildIDJAG builds the verifier with go/idjag's own configuration reader,
// handing it this module's replay store.
func buildIDJAG(c *idjagCase) (*idjagBuilt, error) {
	clock := time.Unix(0, 0)
	b := &idjagBuilt{clock: &clock, fake: &fakeHTTP{resp: c.HTTP, counts: map[string]int{}}}
	now := func() time.Time { return *b.clock }
	opt := config.Options{HTTPClient: &http.Client{Transport: b.fake, Timeout: 5 * time.Second}, Now: now}
	if c.ReplayStore == "failing" {
		opt.Replay = failingStore{}
	} else {
		m := replay.NewMemory(0)
		m.SetClock(now)
		opt.Replay = m
	}
	v, err := idjag.FromConfig(c.Verifier, c.Registrations, opt)
	if err != nil {
		return nil, err
	}
	b.v = v
	return b, nil
}

func TestIDJAGVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/idjag.json")
	if err != nil {
		t.Fatal(err)
	}
	var f idjagFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	pass := 0
	for i := range f.Cases {
		c := &f.Cases[i]
		t.Run(c.ID, func(t *testing.T) {
			b, err := buildIDJAG(c)
			if c.ConfigError != "" {
				if err == nil {
					t.Fatalf("configuration accepted; want %s", c.ConfigError)
				}
				var ce *config.Error
				if !errors.As(err, &ce) || ce.Code != c.ConfigError {
					t.Fatalf("configuration refused as %v; want %s", err, c.ConfigError)
				}
				pass++
				return
			}
			if err != nil {
				t.Fatalf("build: %v", err)
			}
			for si, s := range c.Steps {
				sec, frac := math.Modf(s.Now)
				*b.clock = time.Unix(int64(sec), int64(frac*1e9))
				req := idjag.Request{ClientID: s.Request.ClientID, Scope: s.Request.Scope,
					ActorToken: s.Request.ActorToken, DPoP: s.Request.DPoP}
				if s.Request.Resource != nil {
					req.Resource = *s.Request.Resource
				}
				r, err := b.v.Verify(context.Background(), s.Request.Assertion, req)
				err = wag.FromIDJAG(err)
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
				e := s.Expect
				if u := e.User; u != nil {
					tenant := ""
					if u.Tenant != nil {
						tenant = *u.Tenant
					}
					if r.User != (idjag.User{Issuer: u.Issuer, Tenant: tenant, Subject: u.Subject}) {
						t.Fatalf("step %d: user %+v; want %+v", si, r.User, u)
					}
				}
				if e.ClientID != nil && r.ClientID != *e.ClientID {
					t.Fatalf("step %d: client %q; want %q", si, r.ClientID, *e.ClientID)
				}
				if e.Scope != nil && r.Scope != *e.Scope {
					t.Fatalf("step %d: scope %q; want %q", si, r.Scope, *e.Scope)
				}
				if e.Resources != nil && !slices.Equal(r.Resources, e.Resources) {
					t.Fatalf("step %d: resources %v; want %v", si, r.Resources, e.Resources)
				}
				if e.Email != nil && r.Email != *e.Email {
					t.Fatalf("step %d: email %q; want %q", si, r.Email, *e.Email)
				}
				if e.Email == nil && r.Email != "" {
					t.Fatalf("step %d: email returned (%q); the vector expects none", si, r.Email)
				}
				if want := e.EmailVerified != nil && *e.EmailVerified; r.EmailVerified != want {
					t.Fatalf("step %d: email_verified %v; want %v", si, r.EmailVerified, want)
				}
				if e.AudSub != nil && r.AudSub != *e.AudSub {
					t.Fatalf("step %d: aud_sub %q; want %q", si, r.AudSub, *e.AudSub)
				}
				if e.AudSub == nil && r.AudSub != "" {
					t.Fatalf("step %d: aud_sub returned (%q); the vector expects none", si, r.AudSub)
				}
				for k, want := range e.Claims {
					if got, ok := r.Claims[k]; !ok || !jsonEqual(got, want) {
						t.Fatalf("step %d: claim %s = %s; want %s", si, k, got, want)
					}
				}
			}
			pass++
		})
	}
	t.Logf("%d of %d ID-JAG vector cases pass", pass, len(f.Cases))

	for _, d := range f.Dispatch {
		if got := wag.Dispatch(d.Assertion); got != d.Expect {
			t.Errorf("dispatch %s: %q; want %q", d.ID, got, d.Expect)
		}
	}
	for _, m := range f.Metadata {
		got, err := wag.GrantMetadata(m.Input.Base, m.Input.Issuer, m.Input.TokenEndpoint, m.Input.Profiles, m.Input.CIMD)
		if e, ok := m.Expect["error"]; ok {
			if err == nil || !strings.HasPrefix(err.Error(), strings.Trim(string(e), `"`)+":") {
				t.Errorf("metadata %s: got %v; want error %s", m.ID, err, e)
			}
			continue
		}
		if err != nil {
			t.Errorf("metadata %s: %v", m.ID, err)
			continue
		}
		gb, _ := json.Marshal(got)
		var gotRaw map[string]json.RawMessage
		_ = json.Unmarshal(gb, &gotRaw)
		if len(gotRaw) != len(m.Expect) {
			t.Errorf("metadata %s: members %s; want exactly %d", m.ID, gb, len(m.Expect))
		}
		for k, want := range m.Expect {
			if !jsonEqual(gotRaw[k], want) {
				t.Errorf("metadata %s: %s = %s; want %s", m.ID, k, gotRaw[k], want)
			}
		}
	}
	// The sign vectors describe a signer for tests and mock identity
	// providers; this module has none yet, so they are not run.
	t.Logf("%d sign vectors not run (no ID-JAG signer in this module)", len(f.Sign))
}

// TestIDJAGCheckThenConsume: a grant that expires between Check and Consume
// is refused, and Check alone never spends the jti.
func TestIDJAGCheckThenConsume(t *testing.T) {
	raw, err := os.ReadFile("testdata/idjag.json")
	if err != nil {
		t.Fatal(err)
	}
	var f idjagFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	c := &f.Cases[0]
	if c.ID != "accept-rs256" {
		t.Fatalf("first case is %s", c.ID)
	}
	s := c.Steps[0]
	req := idjag.Request{ClientID: s.Request.ClientID, Scope: s.Request.Scope}
	at := func(b *idjagBuilt, sec float64) { *b.clock = time.Unix(int64(sec), 0) }

	b, err := buildIDJAG(c)
	if err != nil {
		t.Fatal(err)
	}
	at(b, s.Now)
	for range 2 { // Check does not consume
		if _, err := b.v.Check(context.Background(), s.Request.Assertion, req); err != nil {
			t.Fatal(err)
		}
	}
	r, err := b.v.Check(context.Background(), s.Request.Assertion, req)
	if err != nil {
		t.Fatal(err)
	}
	at(b, float64(r.ExpiresAt.Unix())+3600)
	if err := wag.FromIDJAG(b.v.Consume(context.Background(), r)); wag.AsError(err).Reason != wag.ReasonExpired {
		t.Fatalf("consume after expiry: %v", err)
	}
	at(b, s.Now)
	if err := b.v.Consume(context.Background(), r); err != nil {
		t.Fatalf("consume: %v", err)
	}
	if err := wag.FromIDJAG(b.v.Consume(context.Background(), r)); wag.AsError(err).Reason != wag.ReasonReplay {
		t.Fatalf("second consume: %v", err)
	}
}
