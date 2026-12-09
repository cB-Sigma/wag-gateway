package entra

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cB-Sigma/wag-gateway/backend"
)

// On-behalf-of mode (Microsoft identity platform OBO flow, v2.0 endpoint):
//
//	POST <authority>/<tenant>/oauth2/v2.0/token
//	grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer
//	client_id=<the gateway's app> &client_assertion_type=...&client_assertion=<its own assertion>
//	assertion=<the person's access token for the gateway's app>
//	scope=<params.entra_scope>   (fixed per policy; never offline_access)
//	requested_token_use=on_behalf_of
//
// The request is sent once: a refusal is never retried. A refresh token, if
// Entra returned one anyway, is dropped. Results are cached in memory per
// presented token: the key is (tenant, oid, client, azp, policy, resource,
// scope, SHA-256 of the person's token), as MSAL does for OBO. A new token of
// the same person (after step-up, from another device or another calling
// app) is always exchanged again, so Entra evaluates Conditional Access for
// it. An entry is served until shortly before the earlier of the downstream
// token's and the person's token's expiry.

const (
	jwtBearer = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	// oboCacheMargin is subtracted from a cached token's usable life.
	oboCacheMargin = 2 * time.Minute
	maxClaimsBytes = 4096
)

// scopes a policy may not request on behalf of a person: refresh tokens and
// OpenID Connect sign-in scopes.
var forbiddenScopes = []string{"offline_access", "openid", "profile", "email"}

var guidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

var randRead = rand.Read

func guid(s string) bool { return guidRE.MatchString(s) }

// SupportsPeople implements backend.PeopleSupporter: only on_behalf_of mode
// issues tokens for people (those signed in with Entra).
func (b *Backend) SupportsPeople() bool { return b.cfg.Mode == ModeOBO }

// PeopleOnly implements backend.PeopleOnly.
func (b *Backend) PeopleOnly() bool { return b.cfg.Mode == ModeOBO }

// PeopleParam names the param every policy for people must set.
func (b *Backend) PeopleParam() string { return "entra_scope" }

// UsesSubjectToken implements backend.SubjectTokenUser.
func (b *Backend) UsesSubjectToken() bool { return b.cfg.Mode == ModeOBO }

// OBOTarget implements backend.SubjectTokenUser.
func (b *Backend) OBOTarget() (issuer, appID string) {
	return strings.TrimSuffix(b.cfg.Authority, "/") + "/" + b.cfg.TenantID + "/v2.0", b.cfg.ClientID
}

// CheckPolicy implements backend.PolicyChecker. In on_behalf_of mode
// params.entra_scope is required: one or more delegated scopes of one
// downstream API, without offline_access or OpenID Connect scopes, and not
// the gateway's own application.
func (b *Backend) CheckPolicy(_ string, _ time.Duration, params map[string]string) error {
	if b.cfg.Mode != ModeOBO {
		return nil
	}
	for k := range params {
		if k != "entra_scope" {
			return fmt.Errorf("entra: unknown param %q", k)
		}
	}
	sc := strings.Fields(params["entra_scope"])
	if len(sc) == 0 || len(sc) > 20 || strings.Join(sc, " ") != params["entra_scope"] {
		return errors.New("entra: params.entra_scope is required: the downstream API's delegated scopes, separated by single spaces")
	}
	own := append([]string{b.cfg.ClientID, "api://" + b.cfg.ClientID}, b.cfg.AppIDURIs...)
	for _, s := range sc {
		if slices.Contains(forbiddenScopes, strings.ToLower(s)) {
			return fmt.Errorf("entra: params.entra_scope may not contain %s: the gateway never asks for refresh tokens or sign-in scopes", s)
		}
		for _, o := range own {
			if ls, lo := strings.ToLower(s), strings.ToLower(o); ls == lo || strings.HasPrefix(ls, lo+"/") {
				return errors.New("entra: params.entra_scope names the gateway's own application")
			}
		}
		if strings.ContainsAny(s, "\"\\") {
			return fmt.Errorf("entra: invalid scope %q", s)
		}
	}
	return nil
}

func (b *Backend) issueOBO(ctx context.Context, req *backend.Request) (*backend.Token, error) {
	p := req.Person
	if p == nil || req.Grant != nil || req.SubjectToken == "" || req.SubjectTokenAzp == "" || p.Tenant != b.cfg.TenantID || p.Subject == "" || p.ClientID == "" {
		return nil, errors.New("entra: on_behalf_of needs a person signed in with this tenant and their access token")
	}
	scope := req.Params["entra_scope"]
	if scope == "" {
		return nil, errors.New("entra: params.entra_scope is required")
	}
	now := b.now()
	if !now.Before(req.SubjectTokenExpiry) {
		return nil, backend.Refused(errors.New("entra: the person's token has expired"))
	}
	sum := sha256.Sum256([]byte(req.SubjectToken))
	key := oboKey(p.Tenant, p.Subject, p.ClientID, req.SubjectTokenAzp, req.Policy, req.Resource, scope, hex.EncodeToString(sum[:]))
	if t, ok := b.obo.get(key, now, req.SubjectTokenExpiry); ok {
		return b.oboToken(t, now, true), nil
	}
	assertion, err := b.credential(ctx)
	if err != nil {
		return nil, err
	}
	form := url.Values{
		"grant_type":            {jwtBearer},
		"client_id":             {b.cfg.ClientID},
		"client_assertion_type": {assertionType},
		"client_assertion":      {assertion},
		"assertion":             {req.SubjectToken},
		"scope":                 {scope},
		"requested_token_use":   {"on_behalf_of"},
	}
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, b.tokenEndpoint(), strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	corr := uuid()
	hreq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	hreq.Header.Set("Accept", "application/json")
	// Entra echoes the client request id; it shows in its sign-in logs.
	hreq.Header.Set("client-request-id", corr)
	hreq.Header.Set("return-client-request-id", "true")
	resp, err := b.http.Do(hreq)
	if err != nil {
		return nil, backend.Temporary(fmt.Errorf("entra: on-behalf-of request (client-request-id %s): %w", corr, err))
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, backend.Temporary(err)
	}
	reqID := resp.Header.Get("x-ms-request-id")
	if resp.StatusCode != http.StatusOK {
		return nil, b.oboError(resp.StatusCode, body, corr, reqID, p)
	}
	var out struct {
		TokenType    string `json:"token_type"`
		AccessToken  string `json:"access_token"`
		ExpiresIn    int64  `json:"expires_in"`
		Scope        string `json:"scope"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("entra: on-behalf-of response (client-request-id %s): %w", corr, err)
	}
	if out.AccessToken == "" || out.ExpiresIn <= 0 || out.ExpiresIn > backend.MaxDownstreamExpiresIn ||
		(out.TokenType != "" && !strings.EqualFold(out.TokenType, "Bearer")) {
		return nil, fmt.Errorf("entra: on-behalf-of response (client-request-id %s) without a bearer access_token or with an invalid expires_in", corr)
	}
	// out.RefreshToken is dropped: the gateway never asks for offline_access
	// and never returns or keeps a refresh token.
	granted := out.Scope
	if granted == "" {
		granted = scope
	}
	t := oboEntry{token: out.AccessToken, scope: granted, expires: now.Add(time.Duration(out.ExpiresIn) * time.Second),
		person: personKey(p.Tenant, p.Subject), requestID: corr}
	if reqID != "" {
		t.requestID = corr + " " + reqID
	}
	// Usable until shortly before the earlier of the two expiries: a person
	// whose own token has expired gets nothing more from the cache.
	until := t.expires
	if req.SubjectTokenExpiry.Before(until) {
		until = req.SubjectTokenExpiry
	}
	b.obo.put(key, t, until.Add(-oboCacheMargin), now)
	return b.oboToken(t, now, false), nil
}

func (b *Backend) oboToken(t oboEntry, now time.Time, cached bool) *backend.Token {
	id := t.requestID
	if cached {
		id = "cached:" + id
	}
	return &backend.Token{AccessToken: t.token, TokenType: "Bearer", ExpiresIn: t.expires.Sub(now),
		Scopes: strings.Fields(t.scope), LifetimeSetDownstream: true, DownstreamRequestID: id,
		IssuedTokenType: "urn:ietf:params:oauth:token-type:access_token"}
}

// oboError maps an Entra error response. Conditional Access step-up
// (interaction_required or invalid_grant with a claims member, e.g.
// AADSTS50076, 50079, 50158) becomes a ClaimsChallenge, and every cached
// token of the person is dropped. Nothing is retried.
func (b *Backend) oboError(status int, body []byte, corr, reqID string, p *backend.Person) error {
	var e struct {
		Error         string `json:"error"`
		Description   string `json:"error_description"`
		Codes         []int  `json:"error_codes"`
		CorrelationID string `json:"correlation_id"`
		TraceID       string `json:"trace_id"`
		Claims        string `json:"claims"`
	}
	_ = json.Unmarshal(body, &e)
	// The description's first line holds the AADSTS code and message, never
	// a token.
	err := fmt.Errorf("entra: on-behalf-of: status %d %s %v: %s (client-request-id %s, x-ms-request-id %s, correlation_id %s, trace_id %s)",
		status, safe(e.Error), e.Codes, safe(firstLine(e.Description)), corr, safe(reqID), safe(e.CorrelationID), safe(e.TraceID))
	if (e.Error == "interaction_required" || e.Error == "invalid_grant") && e.Claims != "" {
		b.obo.dropPerson(personKey(p.Tenant, p.Subject))
		var buf bytes.Buffer
		var obj map[string]json.RawMessage
		if len(e.Claims) > maxClaimsBytes || json.Unmarshal([]byte(e.Claims), &obj) != nil || json.Compact(&buf, []byte(e.Claims)) != nil {
			return backend.Refused(fmt.Errorf("%w (with a claims request that is not a JSON object)", err))
		}
		return &backend.ClaimsChallenge{Claims: buf.String(),
			AuthorizationURI: strings.TrimSuffix(b.cfg.Authority, "/") + "/" + b.cfg.TenantID + "/oauth2/v2.0/authorize", Err: err}
	}
	switch {
	case status == http.StatusBadRequest || status == http.StatusUnauthorized || status == http.StatusForbidden:
		return backend.Refused(err)
	case status >= 500 || status == http.StatusTooManyRequests:
		return backend.Temporary(err)
	}
	return err
}

func safe(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

func personKey(tid, oid string) string { return tid + "\x00" + oid }

func oboKey(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		_, _ = h.Write([]byte(p))
		_, _ = h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func uuid() string {
	b := make([]byte, 16)
	_, _ = randRead(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	x := hex.EncodeToString(b)
	return x[0:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:]
}

type oboEntry struct {
	token     string
	scope     string
	expires   time.Time // the downstream token's expiry
	until     time.Time // when the cache stops handing it out
	person    string
	requestID string
}

// oboCache is a bounded in-memory cache. A nil cache caches nothing.
type oboCache struct {
	mu      sync.Mutex
	max     int
	entries map[string]oboEntry
}

func newOBOCache(size int) *oboCache {
	if size < 0 {
		return nil
	}
	return &oboCache{max: size, entries: map[string]oboEntry{}}
}

// get returns an entry usable now by a person whose token expires at
// subjectExp: the entry must not outlive that token (less the margin).
func (c *oboCache) get(key string, now, subjectExp time.Time) (oboEntry, bool) {
	if c == nil {
		return oboEntry{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	if !ok {
		return oboEntry{}, false
	}
	if !now.Before(e.until) {
		delete(c.entries, key)
		return oboEntry{}, false
	}
	if e.until.After(subjectExp.Add(-oboCacheMargin)) {
		return oboEntry{}, false
	}
	return e, true
}

func (c *oboCache) put(key string, e oboEntry, until, now time.Time) {
	if c == nil || !now.Before(until) {
		return
	}
	e.until = until
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.entries[key]; !ok && len(c.entries) >= c.max {
		for k, v := range c.entries {
			if !now.Before(v.until) {
				delete(c.entries, k)
			}
		}
		for k := range c.entries { // still full: evict arbitrary entries
			if len(c.entries) < c.max {
				break
			}
			delete(c.entries, k)
		}
	}
	c.entries[key] = e
}

func (c *oboCache) dropPerson(person string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, v := range c.entries {
		if v.person == person {
			delete(c.entries, k)
		}
	}
}

// Len reports the number of cached on-behalf-of tokens (tests).
func (b *Backend) Len() int {
	if b.obo == nil {
		return 0
	}
	b.obo.mu.Lock()
	defer b.obo.mu.Unlock()
	return len(b.obo.entries)
}
