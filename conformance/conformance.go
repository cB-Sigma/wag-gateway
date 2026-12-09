// Package conformance is a black-box test suite for authorization servers
// that accept Workload Authorization Grants (WAG). It signs grants with a
// mock Workload Identity Provider (package mockissuer) and sends them to any
// token endpoint, checking that valid grants are accepted and each kind of
// invalid grant is refused with the right OAuth error.
//
// The authorization server under test must be configured to trust the mock
// issuer (by its JWKS URL, so that key rotation can be tested, or by an
// inline JWK Set) and to allow Target.Subject with Target.Claims to obtain a
// token for Target.Resource with Target.Scope.
package conformance

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/cB-Sigma/wag-gateway/mockissuer"
)

// Target describes the authorization server under test and the access it
// grants to the test agent.
type Target struct {
	// TokenEndpoint of the authorization server.
	TokenEndpoint string
	// Audience is the authorization server's issuer identifier (aud of grants).
	Audience string
	// Resource the test agent is allowed; DisallowedResource one it is not.
	Resource           string
	DisallowedResource string
	// Scope the agent may request (may be empty); DisallowedScope one it may
	// not (empty skips the scope test).
	Scope           string
	DisallowedScope string
	// SubjectPrefix is prepended to random agent ids to form sub. Policy at
	// the server must allow any such agent with Claims (e.g. by workspace),
	// so that "previously unseen agent" can be tested.
	SubjectPrefix string
	// Claims added to every grant (e.g. workspace, tenant, agent_id).
	Claims map[string]any
	// TenantClaim, if set, is the claim the server pins; a grant with a
	// different value must be refused.
	TenantClaim string
	// SkipRotation skips the key rotation case (for servers configured with
	// an inline JWK Set rather than a URL).
	SkipRotation bool
	// IDJAG enables the ID-JAG cases (nil skips them).
	IDJAG      *IDJAGTarget
	HTTPClient *http.Client
}

// Result is the outcome of one case.
type Result struct {
	ID          string   `json:"id"`
	Description string   `json:"description"`
	Tags        []string `json:"tags,omitempty"`
	Pass        bool     `json:"pass"`
	Skipped     bool     `json:"skipped,omitempty"`
	Detail      string   `json:"detail,omitempty"`
}

// Case is one conformance check.
type Case struct {
	ID          string
	Description string
	// Tags map the case to external scenario lists, e.g. "oktadev:wrong-typ".
	Tags []string
	run  func(ctx context.Context, e *env) (pass bool, detail string)
}

type env struct {
	t   Target
	wip *mockissuer.Issuer
	// other is an issuer the server does not trust.
	other *mockissuer.Issuer
	n     int
}

type response struct {
	Status int
	Body   map[string]any
}

func (e *env) sub() string {
	e.n++
	return fmt.Sprintf("%sagent-%d-%d", e.t.SubjectPrefix, time.Now().UnixNano(), e.n)
}

// claims returns valid claims; overrides with nil values delete a claim.
func (e *env) claims(iss *mockissuer.Issuer, overrides map[string]any) map[string]any {
	c := iss.Claims(e.sub(), e.t.Audience)
	for k, v := range e.t.Claims {
		c[k] = v
	}
	for k, v := range overrides {
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
	}
	return c
}

func (e *env) header(iss *mockissuer.Issuer, overrides map[string]any) map[string]any {
	h := iss.Header()
	for k, v := range overrides {
		if v == nil {
			delete(h, k)
		} else {
			h[k] = v
		}
	}
	return h
}

func (e *env) sign(iss *mockissuer.Issuer, header, claims map[string]any) (string, error) {
	return iss.Sign(e.header(iss, header), e.claims(iss, claims))
}

func (e *env) post(ctx context.Context, params url.Values) (*response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.t.TokenEndpoint, strings.NewReader(params.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	return e.do(req)
}

func (e *env) do(req *http.Request) (*response, error) {
	c := e.t.HTTPClient
	if c == nil {
		c = &http.Client{Timeout: 15 * time.Second}
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	r := &response{Status: resp.StatusCode}
	_ = json.Unmarshal(b, &r.Body)
	return r, nil
}

func (e *env) request(assertion string, extra ...string) url.Values {
	v := url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"assertion":  {assertion},
		"resource":   {e.t.Resource},
	}
	if e.t.Scope != "" {
		v.Set("scope", e.t.Scope)
	}
	for i := 0; i+1 < len(extra); i += 2 {
		if extra[i+1] == "\x00delete" {
			v.Del(extra[i])
		} else {
			v.Set(extra[i], extra[i+1])
		}
	}
	return v
}

// expectOK checks a successful token response.
func expectOK(r *response) (bool, string) {
	if r.Status != http.StatusOK {
		return false, fmt.Sprintf("want 200, got %d %v", r.Status, r.Body)
	}
	if s, _ := r.Body["access_token"].(string); s == "" {
		return false, "no access_token"
	}
	if tt, _ := r.Body["token_type"].(string); !strings.EqualFold(tt, "bearer") && tt != "" {
		return false, "token_type is " + tt
	}
	if _, ok := r.Body["expires_in"].(float64); !ok {
		return false, "no expires_in"
	}
	if _, ok := r.Body["refresh_token"]; ok {
		return false, "a refresh_token was issued; WAG forbids refresh tokens"
	}
	return true, ""
}

// expectError checks a refusal with one of the allowed OAuth error codes.
func expectError(r *response, codes ...string) (bool, string) {
	if r.Status < 400 || r.Status >= 500 {
		return false, fmt.Sprintf("want 4xx %v, got %d %v", codes, r.Status, r.Body)
	}
	if _, ok := r.Body["access_token"]; ok {
		return false, "refusal carried an access_token"
	}
	got, _ := r.Body["error"].(string)
	for _, c := range codes {
		if got == c {
			return true, ""
		}
	}
	return false, fmt.Sprintf("want error %v, got %q (%v)", codes, got, r.Body["error_description"])
}

// Run executes all cases in order. wip must be the issuer the server trusts.
func Run(ctx context.Context, t Target, wip *mockissuer.Issuer) ([]Result, error) {
	other, err := mockissuer.New("https://untrusted.invalid/issuer", nil)
	if err != nil {
		return nil, err
	}
	e := &env{t: t, wip: wip, other: other}
	var out []Result
	for _, c := range Cases() {
		r := Result{ID: c.ID, Description: c.Description, Tags: c.Tags}
		switch {
		case c.ID == "kid-rotation" && t.SkipRotation,
			c.ID == "scope-not-allowed" && t.DisallowedScope == "",
			c.ID == "tenant-mismatch" && t.TenantClaim == "",
			c.ID == "resource-not-allowed" && t.DisallowedResource == "",
			strings.HasPrefix(c.ID, "idjag-") && (t.IDJAG == nil || t.IDJAG.IDP == nil):
			r.Skipped, r.Pass, r.Detail = true, true, "not configured"
		default:
			r.Pass, r.Detail = c.run(ctx, e)
		}
		out = append(out, r)
	}
	return out, nil
}

// Summary counts results.
func Summary(rs []Result) (passed, failed, skipped int) {
	for _, r := range rs {
		switch {
		case r.Skipped:
			skipped++
		case r.Pass:
			passed++
		default:
			failed++
		}
	}
	return
}
