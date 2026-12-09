// Package vault is a backend for HashiCorp Vault and OpenBao. It never
// forwards the Workload Authorization Grant: the gateway authenticates to
// Vault itself and either
//
//   - returns a scoped Vault token for the agent (mode "token"), or
//   - signs a short-lived SSH user certificate for a public key supplied by
//     the caller of POST /ssh/sign (mode "ssh").
//
// Authentication to Vault is one of:
//
//   - jwt: the gateway signs a short login JWT under its own issuer (sub =
//     "<registration>:<agent sub>", plus wag_* claims) and logs in to Vault's
//     JWT auth method, which trusts the gateway's JWKS. In token mode this is
//     per agent, so Vault's role (bound_claims, token_policies, token_ttl)
//     decides what the agent gets.
//   - approle or kubernetes: the gateway logs in as itself and, in token
//     mode, creates a child token through auth/token/create/<role> with the
//     policy's Vault policies and TTL.
package vault

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/cB-Sigma/wag-gateway/backend"
)

// client is a minimal Vault HTTP API client.
type client struct {
	addr      string
	namespace string
	http      *http.Client
}

func newClient(addr, namespace, caFile string, insecureHTTP bool) (*client, error) {
	u, err := url.Parse(addr)
	schemeOK := u != nil && (u.Scheme == "https" || (insecureHTTP && u.Scheme == "http"))
	if err != nil || u.Host == "" || !schemeOK {
		return nil, fmt.Errorf("vault: address %q must be an https URL", addr)
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		pem, err := os.ReadFile(caFile) //nolint:gosec // administrator-supplied path
		if err != nil {
			return nil, fmt.Errorf("vault: ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("vault: ca_file has no certificates")
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	return &client{
		addr:      strings.TrimSuffix(addr, "/"),
		namespace: namespace,
		http: &http.Client{Timeout: 10 * time.Second, Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
	}, nil
}

// apiError is a non-2xx Vault response.
type apiError struct {
	Status int
	Errors []string
}

func (e *apiError) Error() string {
	return fmt.Sprintf("vault: status %d: %s", e.Status, strings.Join(e.Errors, "; "))
}

type secret struct {
	Data map[string]any `json:"data"`
	Auth *struct {
		ClientToken   string   `json:"client_token"`
		LeaseDuration int64    `json:"lease_duration"`
		Policies      []string `json:"policies"`
		Renewable     bool     `json:"renewable"`
	} `json:"auth"`
}

// post calls a Vault API path with POST.
func (c *client) post(ctx context.Context, path, token string, body any) (*secret, error) {
	return c.call(ctx, http.MethodPost, path, token, body)
}

// get calls a Vault API path with GET.
func (c *client) get(ctx context.Context, path, token string) (*secret, error) {
	return c.call(ctx, http.MethodGet, path, token, nil)
}

func (c *client) call(ctx context.Context, method, path, token string, body any) (*secret, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.addr+"/v1/"+strings.TrimPrefix(path, "/"), rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	if c.namespace != "" {
		req.Header.Set("X-Vault-Namespace", c.namespace)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, backend.Temporary(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, backend.Temporary(err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var e struct {
			Errors []string `json:"errors"`
		}
		_ = json.Unmarshal(b, &e)
		ae := &apiError{Status: resp.StatusCode, Errors: e.Errors}
		switch {
		case resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusForbidden:
			return nil, backend.Refused(ae)
		case resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests:
			return nil, backend.Temporary(ae)
		default:
			return nil, ae
		}
	}
	var s secret
	if len(b) > 0 {
		if err := json.Unmarshal(b, &s); err != nil {
			return nil, fmt.Errorf("vault: decode response: %w", err)
		}
	}
	return &s, nil
}

// selfToken caches the gateway's own Vault token (approle, kubernetes, or
// jwt as the gateway itself).
type selfToken struct {
	mu        sync.Mutex
	token     string
	expires   time.Time
	lastLogin time.Time
	login     func(ctx context.Context) (string, time.Duration, error)
	now       func() time.Time
}

func (s *selfToken) get(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.token != "" && s.now().Add(30*time.Second).Before(s.expires) {
		return s.token, nil
	}
	tok, ttl, err := s.login(ctx)
	if err != nil {
		return "", err
	}
	if ttl <= 0 {
		ttl = time.Minute
	}
	s.token, s.expires, s.lastLogin = tok, s.now().Add(ttl), s.now()
	return tok, nil
}

// invalidate drops the cached token so the next call logs in again, at most
// once every 30 seconds (a plain ACL denial must not cause a login storm).
// tok is the token that was refused: if another request already replaced
// it, the caller simply retries with the new one.
func (s *selfToken) invalidate(tok string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.token != tok {
		return true
	}
	if !s.lastLogin.IsZero() && s.now().Sub(s.lastLogin) < 30*time.Second {
		return false
	}
	s.token = ""
	return true
}
