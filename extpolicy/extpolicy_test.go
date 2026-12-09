package extpolicy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func req() *Request {
	return &Request{Subject: Entity{Type: "agent", ID: "acme:agent-1"}, Action: Action{Name: ActionIssueCredential},
		Resource: Entity{Type: "resource", ID: "https://mcp.example.com"}, Context: map[string]any{"time": "now"}}
}

func client(t *testing.T, kind, url string, mod func(*Options)) *Client {
	t.Helper()
	o := Options{Name: "pdp", Kind: kind, URL: url, AllowHTTP: true, Timeout: 300 * time.Millisecond}
	if mod != nil {
		mod(&o)
	}
	c, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestAuthZEN(t *testing.T) {
	var body []byte
	var path, auth string
	reply := `{"decision": true}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, auth = r.URL.Path, r.Header.Get("Authorization")
		body, _ = io.ReadAll(r.Body)
		_, _ = w.Write([]byte(reply))
	}))
	defer srv.Close()
	c := client(t, KindAuthZEN, srv.URL+"/pdp", func(o *Options) { o.BearerToken = "tok" })
	if d := c.Decide(context.Background(), req()); !d.Allowed || d.Err != nil {
		t.Fatalf("%+v", d)
	}
	var got Request
	if path != "/pdp/access/v1/evaluation" || auth != "Bearer tok" || json.Unmarshal(body, &got) != nil || got.Action.Name != ActionIssueCredential {
		t.Fatalf("path %s auth %s body %s", path, auth, body)
	}
	for _, r := range []string{`{"decision": false}`, `{"decision": "true"}`, `{"decision": null}`, `{}`, `[]`, `not json`, `{"decision": 1}`} {
		reply = r
		if d := c.Decide(context.Background(), req()); d.Allowed {
			t.Errorf("%s allowed", r)
		}
	}
}

func TestOPA(t *testing.T) {
	var in map[string]json.RawMessage
	reply := `{"result": true}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &in)
		_, _ = w.Write([]byte(reply))
	}))
	defer srv.Close()
	if _, err := New(Options{Name: "x", Kind: KindOPA, URL: srv.URL + "/allow", AllowHTTP: true}); err == nil {
		t.Fatal("an OPA url outside /v1/data accepted")
	}
	c := client(t, KindOPA, srv.URL+"/v1/data/wag/allow", nil)
	if d := c.Decide(context.Background(), req()); !d.Allowed {
		t.Fatalf("%+v", d)
	}
	if _, ok := in["input"]; !ok {
		t.Fatal("no input member")
	}
	reply = `{"result": {"allow": true, "reason": "ok"}}`
	if d := c.Decide(context.Background(), req()); !d.Allowed {
		t.Fatalf("object result: %+v", d)
	}
	for _, r := range []string{`{}`, `{"result": false}`, `{"result": {"allow": false}}`, `{"result": {}}`, `{"result": {"allow": "yes"}}`, `{"result": null}`, `{"result": [true]}`} {
		reply = r
		if d := c.Decide(context.Background(), req()); d.Allowed {
			t.Errorf("%s allowed", r)
		}
	}
}

func TestFailClosed(t *testing.T) {
	for name, h := range map[string]http.HandlerFunc{
		"500": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(500)
			_, _ = w.Write([]byte(`{"decision": true}`))
		},
		"slow": func(w http.ResponseWriter, _ *http.Request) {
			time.Sleep(time.Second)
			_, _ = w.Write([]byte(`{"decision": true}`))
		},
		"redirect": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
		},
		"oversized": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"decision": true, "context": {"pad": "` + strings.Repeat("x", MaxResponseSize) + `"}}`))
		},
		"200 then close": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "100")
			_, _ = w.Write([]byte(`{"decision": tr`))
		},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(h)
			defer srv.Close()
			d := client(t, KindAuthZEN, srv.URL, nil).Decide(context.Background(), req())
			if d.Allowed || d.Err == nil {
				t.Fatalf("%+v", d)
			}
		})
	}
	// Unreachable.
	d := client(t, KindAuthZEN, "http://127.0.0.1:1", nil).Decide(context.Background(), req())
	if d.Allowed || d.Err == nil {
		t.Fatalf("%+v", d)
	}
}

func TestCacheAllowsOnly(t *testing.T) {
	var calls atomic.Int32
	allow := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		if allow {
			_, _ = w.Write([]byte(`{"decision": true}`))
		} else {
			_, _ = w.Write([]byte(`{"decision": false}`))
		}
	}))
	defer srv.Close()
	now := time.Unix(1000, 0)
	c := client(t, KindAuthZEN, srv.URL, func(o *Options) { o.CacheTTL = 30 * time.Second; o.Now = func() time.Time { return now } })
	r := req()
	c.Decide(context.Background(), r)
	r.Context["time"] = "later" // the time does not change the key
	if d := c.Decide(context.Background(), r); !d.Cached || calls.Load() != 1 {
		t.Fatalf("not cached: %+v, %d calls", d, calls.Load())
	}
	now = now.Add(31 * time.Second)
	allow = false
	if d := c.Decide(context.Background(), r); d.Allowed {
		t.Fatal("expired allow reused")
	}
	if d := c.Decide(context.Background(), r); d.Allowed || d.Cached || calls.Load() != 3 {
		t.Fatalf("deny cached: %+v %d", d, calls.Load())
	}
}

func TestOptions(t *testing.T) {
	for name, o := range map[string]Options{
		"http without dev": {Name: "a", Kind: KindAuthZEN, URL: "http://pdp.example.com"},
		"userinfo":         {Name: "a", Kind: KindAuthZEN, URL: "https://u:p@pdp.example.com"},
		"query":            {Name: "a", Kind: KindAuthZEN, URL: "https://pdp.example.com/?x=1"},
		"unknown kind":     {Name: "a", Kind: "xacml", URL: "https://pdp.example.com"},
		"long timeout":     {Name: "a", Kind: KindAuthZEN, URL: "https://pdp.example.com", Timeout: time.Hour},
		"long cache":       {Name: "a", Kind: KindAuthZEN, URL: "https://pdp.example.com", CacheTTL: time.Hour},
		"newline in token": {Name: "a", Kind: KindAuthZEN, URL: "https://pdp.example.com", BearerToken: "a\nb"},
		"NUL in token":     {Name: "a", Kind: KindAuthZEN, URL: "https://pdp.example.com", BearerToken: "a\x00b"},
		"bare query":       {Name: "a", Kind: KindAuthZEN, URL: "https://pdp.example.com?"},
		"bare fragment":    {Name: "a", Kind: KindAuthZEN, URL: "https://pdp.example.com/x#"},
		"OPA dot-dot":      {Name: "a", Kind: KindOPA, URL: "https://opa.example.com/v1/data/../../health"},
		"OPA whole tree":   {Name: "a", Kind: KindOPA, URL: "https://opa.example.com/v1/data/"},
		"OPA double slash": {Name: "a", Kind: KindOPA, URL: "https://opa.example.com/v1/data//wag/allow"},
		"OPA encoded":      {Name: "a", Kind: KindOPA, URL: "https://opa.example.com/v1/data/a%2Fb"},
		"dot segment":      {Name: "a", Kind: KindAuthZEN, URL: "https://pdp.example.com/a/../b"},
		"double slash":     {Name: "a", Kind: KindAuthZEN, URL: "https://pdp.example.com//"},
		"encoded dots":     {Name: "a", Kind: KindAuthZEN, URL: "https://pdp.example.com/%2e%2e/"},
		"DEL in token":     {Name: "a", Kind: KindAuthZEN, URL: "https://pdp.example.com", BearerToken: "a\x7fb"},
		"cert without key": {Name: "a", Kind: KindAuthZEN, URL: "https://pdp.example.com", CertFile: "x"},
	} {
		if _, err := New(o); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestDuplicateMembers(t *testing.T) {
	for kind, bodies := range map[string][]string{
		KindAuthZEN: {`{"decision":false,"decision":true}`, `{"decision":true,"context":{"a":1,"a":2}}`,
			`{"decision":false,"\u0064ecision":true}`, `{"x":{},"decision":false,"y":[{}],"decision":true}`,
			`{"x":[{"a":1,"a":1}],"decision":true}`, `{"decision":true}{"decision":true}`},
		KindOPA: {`{"result":false,"result":{"allow":true}}`, `{"result":{"allow":false,"allow":true}}`},
	} {
		for _, b := range bodies {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(b)) }))
			u := srv.URL
			if kind == KindOPA {
				u += "/v1/data/wag/allow"
			}
			d := client(t, kind, u, nil).Decide(context.Background(), req())
			srv.Close()
			if d.Allowed || d.Err == nil {
				t.Errorf("%s %s: %+v", kind, b, d)
			}
		}
	}
	// Repeated names in different objects are fine.
	if err := noDuplicates([]byte(`{"decision":true,"context":{"decision":1,"x":[{"a":1},{"a":2}]}}`)); err != nil {
		t.Fatal(err)
	}
}

func TestEndpoint(t *testing.T) {
	var got atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.Store(r.URL.Path)
		_, _ = w.Write([]byte(`{"decision":true}`))
	}))
	defer srv.Close()
	for _, base := range []string{srv.URL, srv.URL + "/", srv.URL + "/pdp", srv.URL + "/pdp/"} {
		client(t, KindAuthZEN, base, nil).Decide(context.Background(), req())
		want := strings.TrimSuffix(strings.TrimPrefix(base, srv.URL), "/") + "/access/v1/evaluation"
		if got.Load() != want {
			t.Errorf("%s: posted to %v, want %s", base, got.Load(), want)
		}
	}
}

func TestUnavailable(t *testing.T) {
	for name, c := range map[string]struct {
		h    http.HandlerFunc
		want bool
	}{
		"503":       {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) }, true},
		"slow":      {func(_ http.ResponseWriter, _ *http.Request) { time.Sleep(time.Second) }, true},
		"403":       {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(403) }, false},
		"429":       {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(429) }, true},
		"undefined": {func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{}`)) }, false},
		"oversized": {func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"decision": true, "pad": "` + strings.Repeat("x", MaxResponseSize) + `"}`))
		}, false},
	} {
		srv := httptest.NewServer(c.h)
		d := client(t, KindAuthZEN, srv.URL, nil).Decide(context.Background(), req())
		srv.Close()
		if d.Allowed || d.Err == nil || d.Unavailable != c.want || d.RequestID == "" {
			t.Errorf("%s: %+v", name, d)
		}
	}
	if d := client(t, KindAuthZEN, "http://127.0.0.1:1", nil).Decide(context.Background(), req()); !d.Unavailable {
		t.Errorf("unreachable: %+v", d)
	}
}

func TestCacheTTLFromSend(t *testing.T) {
	now := time.Unix(1000, 0)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		now = now.Add(20 * time.Second) // the PDP is slow
		_, _ = w.Write([]byte(`{"decision": true}`))
	}))
	defer srv.Close()
	c := client(t, KindAuthZEN, srv.URL, func(o *Options) { o.CacheTTL = 30 * time.Second; o.Now = func() time.Time { return now } })
	c.Decide(context.Background(), req())
	now = now.Add(11 * time.Second) // 31s after sending, 11s after the answer
	if d := c.Decide(context.Background(), req()); d.Cached {
		t.Fatal("allow cached past cache_ttl from when it was asked")
	}
}

// A PDP that is slow gets at most max_concurrent requests at once; a request
// that finds no slot within the timeout is refused as unavailable.
func TestMaxConcurrent(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
		_, _ = w.Write([]byte(`{"decision": true}`))
	}))
	defer srv.Close()
	defer close(release)
	// Counted where the client sends: a request is in flight from the
	// moment it is sent until the client has its answer or gives up.
	ct := &countingTransport{next: http.DefaultTransport}
	c := client(t, KindAuthZEN, srv.URL, func(o *Options) {
		o.MaxConcurrent = 2
		o.Timeout = 200 * time.Millisecond
		o.HTTPClient = &http.Client{Transport: ct}
	})
	results := make(chan Decision, 5)
	for range 5 {
		go func() { results <- c.Decide(context.Background(), req()) }()
	}
	for range 5 {
		if d := <-results; d.Allowed || !d.Unavailable || d.Err == nil {
			t.Fatalf("%+v", d)
		}
	}
	if p := ct.peak.Load(); p > 2 || p == 0 {
		t.Fatalf("%d requests in flight; max_concurrent is 2", p)
	}
	for _, n := range []int{-1, MaxMaxConcurrent + 1} {
		if _, err := New(Options{Name: "p", Kind: KindAuthZEN, URL: "https://pdp.example.com", MaxConcurrent: n}); err == nil {
			t.Errorf("max_concurrent %d accepted", n)
		}
	}
}

// With a cache, identical requests in flight share one PDP call; a caller
// giving up does not fail the others; different requests are asked apart.
func TestSharedInFlight(t *testing.T) {
	var calls atomic.Int32
	gate := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		<-gate
		_, _ = w.Write([]byte(`{"decision": true}`))
	}))
	defer srv.Close()
	c := client(t, KindAuthZEN, srv.URL, func(o *Options) { o.CacheTTL = time.Minute; o.Timeout = 2 * time.Second })

	cancelled, cancel := context.WithCancel(context.Background())
	first := make(chan Decision, 1)
	go func() { first <- c.Decide(cancelled, req()) }()
	for calls.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	results := make(chan Decision, 4)
	for range 4 {
		go func() { results <- c.Decide(context.Background(), req()) }()
	}
	time.Sleep(50 * time.Millisecond)
	cancel() // the first caller gives up
	if d := <-first; d.Allowed || !d.Unavailable {
		t.Fatalf("cancelled caller: %+v", d)
	}
	close(gate)
	for range 4 {
		if d := <-results; !d.Allowed || d.Err != nil {
			t.Fatalf("%+v", d)
		}
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("%d PDP calls for identical requests; want 1", n)
	}
	// Anything that changes the question is asked again, never answered from
	// the cache or a shared call.
	for name, mod := range map[string]func(*Request){
		"scopes": func(r *Request) { r.Context["scopes"] = []string{"tickets:read", "admin"} },
		"params": func(r *Request) {
			r.Resource.Properties = map[string]any{"params": map[string]string{"aws_role_arn": "arn:other"}}
		},
		"principals": func(r *Request) { r.Resource.Properties = map[string]any{"ssh_principals": []string{"root"}} },
		"subject":    func(r *Request) { r.Subject.ID = "acme:agent-2" },
		"resource":   func(r *Request) { r.Resource.ID = "https://mcp.example.com/" },
	} {
		before := calls.Load()
		r := req()
		mod(r)
		if d := c.Decide(context.Background(), r); d.Cached || calls.Load() != before+1 {
			t.Errorf("%s: answered without asking (%+v)", name, d)
		}
	}
	// The time alone does not change the question.
	r := req()
	r.Context["time"] = "later"
	if d := c.Decide(context.Background(), r); !d.Cached {
		t.Errorf("same request at another time was asked again")
	}
}

// Callers that give up do not keep PDP calls, or max_concurrent slots,
// busy: a merged call is cancelled when its last caller leaves, and a
// caller that has already gone does not start one.
func TestCallersThatLeaveFreeSlots(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), "victim") {
			_, _ = w.Write([]byte(`{"decision": true}`))
			return
		}
		<-r.Context().Done() // hangs until the gateway hangs up
	}))
	defer srv.Close()
	for _, ttl := range []time.Duration{0, time.Minute} {
		c := client(t, KindAuthZEN, srv.URL, func(o *Options) { o.MaxConcurrent = 1; o.CacheTTL = ttl; o.Timeout = 2 * time.Second })
		for i := range 20 {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
			r := req()
			r.Subject.ID = fmt.Sprint("gone-", i)
			if d := c.Decide(ctx, r); d.Allowed || !d.Unavailable {
				t.Fatalf("%+v", d)
			}
			cancel()
		}
		start := time.Now()
		victim := req()
		victim.Subject.ID = "victim"
		if d := c.Decide(context.Background(), victim); !d.Allowed || time.Since(start) > time.Second {
			t.Fatalf("cache_ttl %s: %+v after %s; callers that left still hold the slot", ttl, d, time.Since(start))
		}
		// A caller that has already gone does not reach the PDP.
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		before := calls.Load()
		if d := c.Decide(ctx, req()); d.Allowed || !d.Unavailable || calls.Load() != before {
			t.Fatalf("cancelled caller: %+v, %d calls", d, calls.Load()-before)
		}
	}
}

// Invalid UTF-8 would reach the PDP and the cache as U+FFFD, merging
// different values; such a request is refused.
func TestInvalidUTF8Refused(t *testing.T) {
	c := client(t, KindAuthZEN, "http://127.0.0.1:1", func(o *Options) { o.CacheTTL = time.Minute })
	for name, mod := range map[string]func(*Request){
		"subject":  func(r *Request) { r.Subject.ID = "u\xff" },
		"property": func(r *Request) { r.Resource.Properties = map[string]any{"params": map[string]string{"k": "v\xfe"}} },
		"scope":    func(r *Request) { r.Context["scopes"] = []string{"a\xff"} },
		"map key":  func(r *Request) { r.Subject.Properties = map[string]any{"k\xff": "v"} },
	} {
		r := req()
		mod(r)
		if d := c.Decide(context.Background(), r); d.Allowed || d.Err == nil || !strings.Contains(d.Err.Error(), "UTF-8") {
			t.Errorf("%s: %+v", name, d)
		}
	}
}

type countingTransport struct {
	next           http.RoundTripper
	inFlight, peak atomic.Int32
}

func (c *countingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	n := c.inFlight.Add(1)
	defer c.inFlight.Add(-1)
	for {
		p := c.peak.Load()
		if n <= p || c.peak.CompareAndSwap(p, n) {
			break
		}
	}
	resp, err := c.next.RoundTrip(r)
	if err == nil {
		// Count until the body is read, as the client does.
		b, rerr := io.ReadAll(resp.Body)
		resp.Body.Close()
		resp.Body = io.NopCloser(strings.NewReader(string(b)))
		if rerr != nil {
			return nil, rerr
		}
	}
	return resp, err
}
