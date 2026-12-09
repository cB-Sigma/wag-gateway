// Package extpolicy asks an external policy decision point (PDP) whether a
// request that wag-gateway's own policy already allows may go ahead: the
// OpenID AuthZEN Access Evaluation API, or Open Policy Agent's data API.
//
// The external decision can only narrow: the gateway asks only after its
// own rules allow, and grants only if the PDP also says yes. Every failure
// (timeout, transport error, non-200 status, oversized or malformed body,
// missing decision) is a "no".
package extpolicy

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Kinds of PDP.
const (
	KindAuthZEN = "authzen"
	KindOPA     = "opa"
)

// Limits.
const (
	DefaultTimeout  = 2 * time.Second
	MaxTimeout      = 10 * time.Second
	MaxResponseSize = 64 << 10
	MaxCacheTTL     = time.Minute
	// DefaultMaxConcurrent and MaxMaxConcurrent bound the requests in flight
	// to one PDP; a request that finds no free slot within the timeout is
	// refused as unavailable.
	DefaultMaxConcurrent = 64
	MaxMaxConcurrent     = 1024
	maxCacheEntries      = 10000
)

// Entity is an AuthZEN subject or resource.
type Entity struct {
	Type       string         `json:"type"`
	ID         string         `json:"id"`
	Properties map[string]any `json:"properties,omitempty"`
}

// Action is an AuthZEN action.
type Action struct {
	Name       string         `json:"name"`
	Properties map[string]any `json:"properties,omitempty"`
}

// Request is one access evaluation, in the AuthZEN shape. OPA receives the
// same object as its input.
type Request struct {
	Subject  Entity         `json:"subject"`
	Action   Action         `json:"action"`
	Resource Entity         `json:"resource"`
	Context  map[string]any `json:"context,omitempty"`
}

// ActionIssueCredential is the action the gateway asks about when it issues
// a token or credential; ActionSignSSHCertificate when /ssh/sign signs a
// certificate, with the exact principals and lifetime.
const (
	ActionIssueCredential    = "issue_credential"
	ActionSignSSHCertificate = "sign_ssh_certificate"
)

// Decision is the outcome. Allowed is false on every failure, with Err set.
type Decision struct {
	Allowed bool
	// Cached says the decision came from the cache.
	Cached bool
	// Shared says the decision was the answer to an identical request
	// already in flight (only with a cache).
	Shared bool
	// RequestID is the X-Request-ID sent to the PDP, for correlating logs.
	RequestID string
	Err       error
	// Unavailable marks an error worth retrying: the PDP could not be
	// reached, timed out, failed with a 5xx or 429, or its body could not be read.
	// A PDP that answers with anything else it should not (a 4xx, an
	// undefined OPA rule, a malformed decision) is a final refusal.
	Unavailable bool
}

// Options configure a Client.
type Options struct {
	Name string
	Kind string // KindAuthZEN or KindOPA
	// URL is the PDP's base URL (AuthZEN: the request goes to
	// URL + "/access/v1/evaluation") or, for OPA, the full data API URL of
	// the rule (https://opa:8181/v1/data/wag/allow).
	URL     string
	Timeout time.Duration
	// BearerToken is sent as Authorization: Bearer (read from a file by
	// the configuration).
	BearerToken string
	// CAFile, CertFile and KeyFile configure TLS (custom CA; mTLS client
	// certificate).
	CAFile, CertFile, KeyFile string
	// CacheTTL caches allow decisions for identical requests (0: off; at
	// most MaxCacheTTL). Denials are never cached.
	CacheTTL time.Duration
	// MaxConcurrent bounds the requests in flight (0: DefaultMaxConcurrent).
	MaxConcurrent int
	// AllowHTTP permits an http:// URL (development only).
	AllowHTTP bool
	// HTTPClient replaces the default client (tests).
	HTTPClient *http.Client
	Now        func() time.Time
}

// Client asks one PDP.
type Client struct {
	opt  Options
	url  string
	http *http.Client

	sem chan struct{} // one slot per request in flight

	mu      sync.Mutex
	cache   map[string]time.Time // request hash -> allow until
	flights map[string]*flight   // request hash -> the call in flight
}

// flight is one PDP call shared by identical requests. It is cancelled when
// the last caller waiting for it gives up, so callers that leave never keep
// a call (or a max_concurrent slot) busy.
type flight struct {
	done    chan struct{} // closed once d is set
	d       Decision
	waiters int // guarded by Client.mu
	cancel  context.CancelFunc
}

// New validates the options and builds a client.
func New(opt Options) (*Client, error) {
	if opt.Name == "" {
		return nil, errors.New("external policy: name is required")
	}
	if opt.Kind != KindAuthZEN && opt.Kind != KindOPA {
		return nil, fmt.Errorf("external policy %q: type must be %s or %s", opt.Name, KindAuthZEN, KindOPA)
	}
	u, err := url.Parse(opt.URL)
	if err != nil || u.Host == "" || u.User != nil || strings.ContainsAny(opt.URL, "?#") ||
		(u.Scheme != "https" && (!opt.AllowHTTP || u.Scheme != "http")) {
		return nil, fmt.Errorf("external policy %q: url must be an https URL without userinfo, query or fragment", opt.Name)
	}
	if p := strings.TrimSuffix(u.Path, "/"); u.RawPath != "" || strings.Contains(u.Path, "//") || (p != "" && path.Clean(p) != p) {
		return nil, fmt.Errorf("external policy %q: the url path must be plain: no encoded characters, '.' or '..' segments, or '//'", opt.Name)
	}
	if opt.Kind == KindOPA && (!strings.HasPrefix(u.Path, "/v1/data/") || path.Clean(u.Path) != u.Path ||
		strings.TrimPrefix(u.Path, "/v1/data/") == "") {
		return nil, fmt.Errorf("external policy %q: an OPA url names a rule: https://host/v1/data/<package path>/<rule>", opt.Name)
	}
	if opt.Timeout == 0 {
		opt.Timeout = DefaultTimeout
	}
	if opt.Timeout < 0 || opt.Timeout > MaxTimeout {
		return nil, fmt.Errorf("external policy %q: timeout must be at most %s", opt.Name, MaxTimeout)
	}
	if opt.CacheTTL < 0 || opt.CacheTTL > MaxCacheTTL {
		return nil, fmt.Errorf("external policy %q: cache_ttl must be at most %s", opt.Name, MaxCacheTTL)
	}
	for _, r := range opt.BearerToken {
		if r < 0x20 || r == 0x7f {
			return nil, fmt.Errorf("external policy %q: the bearer token contains a control character", opt.Name)
		}
	}
	if opt.MaxConcurrent == 0 {
		opt.MaxConcurrent = DefaultMaxConcurrent
	}
	if opt.MaxConcurrent < 0 || opt.MaxConcurrent > MaxMaxConcurrent {
		return nil, fmt.Errorf("external policy %q: max_concurrent must be between 1 and %d", opt.Name, MaxMaxConcurrent)
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	c := &Client{opt: opt, url: u.String(), cache: map[string]time.Time{}, flights: map[string]*flight{},
		sem: make(chan struct{}, opt.MaxConcurrent)}
	if opt.Kind == KindAuthZEN {
		c.url = u.JoinPath("access/v1/evaluation").String()
	}
	c.http = opt.HTTPClient
	if c.http == nil {
		tc := &tls.Config{MinVersion: tls.VersionTLS12}
		if opt.CAFile != "" {
			pem, err := os.ReadFile(opt.CAFile) //nolint:gosec // administrator-supplied path
			if err != nil {
				return nil, fmt.Errorf("external policy %q: ca_file: %w", opt.Name, err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return nil, fmt.Errorf("external policy %q: ca_file holds no certificate", opt.Name)
			}
			tc.RootCAs = pool
		}
		if (opt.CertFile == "") != (opt.KeyFile == "") {
			return nil, fmt.Errorf("external policy %q: cert_file and key_file go together", opt.Name)
		}
		if opt.CertFile != "" {
			cert, err := tls.LoadX509KeyPair(opt.CertFile, opt.KeyFile)
			if err != nil {
				return nil, fmt.Errorf("external policy %q: client certificate: %w", opt.Name, err)
			}
			tc.Certificates = []tls.Certificate{cert}
		}
		c.http = &http.Client{
			Timeout: opt.Timeout,
			// Never follow redirects: the PDP is exactly the configured URL.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport: &http.Transport{
				Proxy: http.ProxyFromEnvironment, TLSClientConfig: tc, MaxIdleConnsPerHost: 8,
				ResponseHeaderTimeout: opt.Timeout, IdleConnTimeout: 90 * time.Second,
			},
		}
	}
	return c, nil
}

// Name returns the configured name (for logs).
func (c *Client) Name() string { return c.opt.Name }

// Kind returns the PDP kind.
func (c *Client) Kind() string { return c.opt.Kind }

// Decide asks the PDP. It never returns Allowed on an error.
func (c *Client) Decide(ctx context.Context, req *Request) Decision {
	if err := ctx.Err(); err != nil {
		return Decision{Unavailable: true, Err: fmt.Errorf("external policy %s: %w", c.opt.Name, err)}
	}
	if !validStrings(req) {
		// JSON would turn invalid UTF-8 into U+FFFD, so two different
		// values would reach the PDP (and the cache) as one.
		return Decision{Err: fmt.Errorf("external policy %s: the request contains invalid UTF-8", c.opt.Name)}
	}
	body, err := json.Marshal(req)
	if err != nil {
		return Decision{Err: err}
	}
	if c.opt.Kind == KindOPA {
		body, err = json.Marshal(map[string]json.RawMessage{"input": body})
		if err != nil {
			return Decision{Err: err}
		}
	}
	key := ""
	if c.opt.CacheTTL > 0 {
		if key, err = cacheKey(req); err != nil {
			return Decision{Err: fmt.Errorf("external policy %s: %w", c.opt.Name, err)}
		}
		c.mu.Lock()
		until, ok := c.cache[key]
		c.mu.Unlock()
		if ok && c.opt.Now().Before(until) {
			return Decision{Allowed: true, Cached: true}
		}
		return c.shared(ctx, body, key)
	}
	return c.ask(ctx, body, "")
}

// shared asks once for identical requests in flight. The call runs in its
// own context (with the timeout), so one caller giving up does not fail the
// others; when the last caller waiting for it gives up, it is cancelled.
func (c *Client) shared(ctx context.Context, body []byte, key string) Decision {
	c.mu.Lock()
	f, joined := c.flights[key]
	if !joined {
		fctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		f = &flight{done: make(chan struct{}), cancel: cancel}
		c.flights[key] = f
		go func() {
			d := c.ask(fctx, body, key)
			c.mu.Lock()
			if c.flights[key] == f {
				delete(c.flights, key)
			}
			c.mu.Unlock()
			f.d = d
			close(f.done)
			cancel()
		}()
	}
	f.waiters++
	c.mu.Unlock()
	select {
	case <-f.done:
		c.mu.Lock()
		f.waiters--
		c.mu.Unlock()
		d := f.d
		d.Shared = joined
		return d
	case <-ctx.Done():
		c.mu.Lock()
		f.waiters--
		if f.waiters == 0 {
			// Nobody is waiting: stop the call, and let the next identical
			// request start a new one.
			f.cancel()
			if c.flights[key] == f {
				delete(c.flights, key)
			}
		}
		c.mu.Unlock()
		return Decision{Unavailable: true, Err: fmt.Errorf("external policy %s: %w", c.opt.Name, ctx.Err())}
	}
}

// ask sends one request to the PDP; key, if set, caches an allow.
func (c *Client) ask(ctx context.Context, body []byte, key string) Decision {
	ctx, cancel := context.WithTimeout(ctx, c.opt.Timeout)
	defer cancel()
	select {
	case c.sem <- struct{}{}:
		defer func() { <-c.sem }()
	case <-ctx.Done():
		return Decision{Unavailable: true, Err: fmt.Errorf("external policy %s: no free request slot (max_concurrent %d): %w",
			c.opt.Name, c.opt.MaxConcurrent, ctx.Err())}
	}
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return Decision{Err: err}
	}
	hreq.Header.Set("Content-Type", "application/json")
	hreq.Header.Set("Accept", "application/json")
	rid := newRequestID()
	hreq.Header.Set("X-Request-ID", rid)
	sent := c.opt.Now() // a cached allow lasts cache_ttl from when it was asked
	if c.opt.BearerToken != "" {
		hreq.Header.Set("Authorization", "Bearer "+c.opt.BearerToken)
	}
	resp, err := c.http.Do(hreq)
	if err != nil {
		return Decision{RequestID: rid, Unavailable: true, Err: fmt.Errorf("external policy %s: %w", c.opt.Name, err)}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, MaxResponseSize))
		return Decision{RequestID: rid, Unavailable: resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests,
			Err: fmt.Errorf("external policy %s: HTTP %d", c.opt.Name, resp.StatusCode)}
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseSize+1))
	if err != nil {
		return Decision{RequestID: rid, Unavailable: true, Err: fmt.Errorf("external policy %s: %w", c.opt.Name, err)}
	}
	if len(raw) > MaxResponseSize {
		return Decision{RequestID: rid, Err: fmt.Errorf("external policy %s: response larger than %d bytes", c.opt.Name, MaxResponseSize)}
	}
	allowed, err := c.parse(raw)
	if err != nil {
		return Decision{RequestID: rid, Err: fmt.Errorf("external policy %s: %w", c.opt.Name, err)}
	}
	if allowed && key != "" {
		c.mu.Lock()
		if len(c.cache) >= maxCacheEntries {
			c.cache = map[string]time.Time{} // simple bound: start over
		}
		c.cache[key] = sent.Add(c.opt.CacheTTL)
		c.mu.Unlock()
	}
	return Decision{Allowed: allowed, RequestID: rid}
}

func newRequestID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// parse reads the decision strictly: AuthZEN {"decision": true|false, ...};
// OPA {"result": true|false} or {"result": {"allow": true|false, ...}}.
// Anything else, including a missing or non-boolean decision (OPA's
// undefined rule omits "result"), is an error.
func (c *Client) parse(raw []byte) (bool, error) {
	if err := noDuplicates(raw); err != nil {
		return false, err
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil || top == nil {
		return false, errors.New("response is not a JSON object")
	}
	boolOf := func(r json.RawMessage) (bool, bool) {
		var b bool
		if bytes.Equal(bytes.TrimSpace(r), []byte("null")) || json.Unmarshal(r, &b) != nil {
			return false, false
		}
		return b, true
	}
	switch c.opt.Kind {
	case KindAuthZEN:
		d, ok := top["decision"]
		if !ok {
			return false, errors.New("response has no decision")
		}
		b, ok := boolOf(d)
		if !ok {
			return false, errors.New("decision is not a boolean")
		}
		return b, nil
	default:
		r, ok := top["result"]
		if !ok {
			return false, errors.New("response has no result (the rule is undefined)")
		}
		if b, ok := boolOf(r); ok {
			return b, nil
		}
		var obj map[string]json.RawMessage
		if json.Unmarshal(r, &obj) != nil || obj == nil {
			return false, errors.New("result is neither a boolean nor an object")
		}
		a, ok := obj["allow"]
		if !ok {
			return false, errors.New("result has no allow")
		}
		b, ok := boolOf(a)
		if !ok {
			return false, errors.New("result.allow is not a boolean")
		}
		return b, nil
	}
}

// cacheKey identifies a request for the allow cache, leaving out the
// request time (which changes on every call).
func cacheKey(req *Request) (string, error) {
	r := *req
	r.Context = map[string]any{}
	for k, v := range req.Context {
		if k != "time" {
			r.Context[k] = v
		}
	}
	b, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// validStrings reports whether every string in the request (names, values
// and map keys, at any depth) is valid UTF-8.
func validStrings(req *Request) bool {
	var ok func(v any) bool
	ok = func(v any) bool {
		switch v := v.(type) {
		case nil, bool, int, int64, float64, json.Number:
			return true
		case string:
			return utf8.ValidString(v)
		case []string:
			for _, s := range v {
				if !utf8.ValidString(s) {
					return false
				}
			}
			return true
		case []any:
			for _, x := range v {
				if !ok(x) {
					return false
				}
			}
			return true
		case map[string]string:
			for k, x := range v {
				if !utf8.ValidString(k) || !utf8.ValidString(x) {
					return false
				}
			}
			return true
		case map[string]any:
			for k, x := range v {
				if !utf8.ValidString(k) || !ok(x) {
					return false
				}
			}
			return true
		default:
			return false // a type the gateway does not send: refuse rather than guess
		}
	}
	return ok(req.Subject.Type) && ok(req.Subject.ID) && ok(req.Subject.Properties) && ok(req.Action.Name) &&
		ok(req.Action.Properties) && ok(req.Resource.Type) && ok(req.Resource.ID) && ok(req.Resource.Properties) && ok(req.Context)
}

// noDuplicates refuses JSON with a repeated member name in any object, so a
// response cannot say both false and true (encoding/json keeps the last).
func noDuplicates(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	type frame struct {
		obj   bool
		key   bool // the next token in this object is a member name
		names map[string]bool
	}
	var stack []*frame
	for {
		t, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return errors.New("response is not valid JSON")
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		if top != nil && top.obj && top.key {
			if d, ok := t.(json.Delim); ok && d == '}' {
				stack = stack[:len(stack)-1]
				continue
			}
			name, _ := t.(string)
			if top.names[name] {
				return fmt.Errorf("response repeats the member %q", name)
			}
			top.names[name] = true
			top.key = false
			continue
		}
		if top != nil && top.obj {
			top.key = true // a value was read; a name comes next
		}
		switch t {
		case json.Delim('{'):
			stack = append(stack, &frame{obj: true, key: true, names: map[string]bool{}})
		case json.Delim('['):
			stack = append(stack, &frame{})
		case json.Delim('}'), json.Delim(']'):
			stack = stack[:len(stack)-1]
			if len(stack) > 0 && stack[len(stack)-1].obj {
				stack[len(stack)-1].key = true
			}
		}
	}
}
