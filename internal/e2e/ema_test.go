package e2e

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/cB-Sigma/wag-gateway/config"
	"github.com/cB-Sigma/wag-gateway/mockissuer"
)

// TestClaudeEnterpriseManagedAuth replays Claude's Enterprise Managed Auth
// (auto-connect) token request as Anthropic documents it: a Claude-issued
// ID-JAG (iss https://identity.anthropic.com/issuers/<id>, discovered through
// a minimal openid-configuration, aud as a one-element array, email, resource,
// scope, aud_tenant, 45 s lifetime), presented by Claude's confidential
// client, a Client ID Metadata Document whose keys are at a jwks_uri, with a
// private_key_jwt client assertion. Stand-ins replace claude.ai and
// identity.anthropic.com.
func TestClaudeEnterpriseManagedAuth(t *testing.T) {
	// claude.ai stand-in: the client metadata documents and their keys.
	var claudeURL string
	var claudeClient *mockissuer.Issuer
	claude := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/oauth/mcp-oauth-client-metadata/confidential_client":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"client_id": claudeURL + r.URL.Path, "client_name": "Claude", "client_uri": claudeURL,
				"redirect_uris":  []string{claudeURL + "/api/mcp/auth_callback"},
				"grant_types":    []string{"authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:jwt-bearer"},
				"response_types": []string{"code"}, "token_endpoint_auth_method": "private_key_jwt",
				"token_endpoint_auth_signing_alg": "ES256", "jwks_uri": claudeURL + "/v1/mcp/jwks",
			})
		case "/v1/mcp/jwks":
			_, _ = w.Write(claudeClient.JWKS())
		default:
			http.NotFound(w, r)
		}
	}))
	defer claude.Close()
	claudeURL = claude.URL
	clientID := claudeURL + "/oauth/mcp-oauth-client-metadata/confidential_client"
	var err error
	if claudeClient, err = mockissuer.New(clientID, nil); err != nil {
		t.Fatal(err)
	}

	// identity.anthropic.com stand-in: one Claude organization's issuer.
	idp := httptest.NewUnstartedServer(nil)
	idp.Start()
	defer idp.Close()
	claudeIss, err := mockissuer.New(idp.URL+"/issuers/q8Zr2kT", nil)
	if err != nil {
		t.Fatal(err)
	}
	// Another Claude organization on the same host, keys served too, whose
	// issuer differs only in its path.
	other, err := mockissuer.New(idp.URL+"/issuers/q8Zr2kTx", nil)
	if err != nil {
		t.Fatal(err)
	}
	idp.Config.Handler = mockissuer.Serve(claudeIss, other)

	logBuf := &syncBuf{}
	host := strings.Split(strings.TrimPrefix(claudeURL, "http://"), ":")[0]
	e := setupLog(t, `  - name: people-claude
    identity_provider: claude-org
    match:
      users: [alex]
      clients: [`+clientID+`]
    resources: [`+docs+`]
    scopes:
      allowed: [docs:read, docs:write]
      default: [docs:read]
identity_providers:
  - name: claude-org
    issuer: `+claudeIss.IssuerURL()+`
    keys: {discovery: true}
    trust_email: true
    email_verified_by_issuer: true
    aud_tenants: [acme-workspace]
    default_resource: `+docs+`
cimd:
  enabled: true
  allowed_hosts: [`+host+`]
  allow_loopback: true
pseudonym_key_file: ${WAG_E2E_PSEUDONYM_KEY}
users:
  - name: alex
    links:
      - identity_provider: claude-org
        email: alex@example.com
`, logBuf)

	// What Claude reads first: the jwt-bearer grant and private_key_jwt in
	// the authorization server metadata.
	resp, err := http.Get(e.srv.URL + "/.well-known/oauth-authorization-server")
	if err != nil {
		t.Fatal(err)
	}
	var md map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&md)
	resp.Body.Close()
	t.Logf("metadata: grant_types_supported %v, token_endpoint_auth_methods_supported %v, client_id_metadata_document_supported %v",
		md["grant_types_supported"], md["token_endpoint_auth_methods_supported"], md["client_id_metadata_document_supported"])

	// A Claude-issued assertion, in the documented shape.
	mint := func(overrides map[string]any) string {
		c := map[string]any{"aud": []string{gwIssuer}, "email": "alex@example.com", "resource": docs,
			"scope": "docs:read", "aud_tenant": "acme-workspace"}
		c["exp"] = claudeIss.Now().Unix() + 45
		for k, v := range overrides {
			c[k] = v
		}
		tok, err := claudeIss.MintIDJAG("abcdefghijklmnopqrstuvwxyz", gwIssuer, clientID, c)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	exchange := func(assertion string, extra ...string) (int, map[string]any) {
		ca, err := claudeClient.MintClientAssertion(clientID, gwIssuer, nil)
		if err != nil {
			t.Fatal(err)
		}
		f := form(assertion, append([]string{"client_id", clientID, "scope", "docs:read", "resource", docs,
			"client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", "client_assertion", ca}, extra...)...)
		req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/token", strings.NewReader(f.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var body map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&body)
		return resp.StatusCode, body
	}

	status, body := exchange(mint(nil))
	t.Logf("Claude-issued assertion: %d %v", status, body)
	if status != 200 {
		t.Fatalf("Claude's documented request was refused: %d %v\n%s", status, body, logBuf.String())
	}
	if _, ok := body["refresh_token"]; ok || body["expires_in"] == nil || body["scope"] != "docs:read" {
		t.Fatalf("token response %v", body)
	}

	// Without a resource parameter or claim: the identity provider's
	// default_resource.
	if status, body := exchangeWithout(t, e.srv.URL, claudeClient, clientID, mint(map[string]any{"resource": nil})); status != 200 {
		t.Fatalf("no resource: %d %v\n%s", status, body, logBuf.String())
	}
	// Whatever typ Claude puts on its client assertion.
	for _, typ := range []any{"JWT", nil} {
		ca, _ := claudeClient.MintClientAssertion(clientID, gwIssuer, nil)
		if typ == nil {
			ca = resignWithoutTyp(t, claudeClient, ca)
		} else {
			ca = resignWithTyp(t, claudeClient, ca, typ.(string))
		}
		if status, body := exchangeCA(t, e.srv.URL, clientID, mint(nil), ca); status != 200 {
			t.Fatalf("client assertion typ %v: %d %v", typ, status, body)
		}
	}

	// Anthropic's "cases to check before launch". Every one is refused.
	// A grant refused before Claude's client is authenticated (the CIMD
	// pre-check, which runs before the client's documents are fetched) is
	// an opaque invalid_client rather than invalid_grant or invalid_target,
	// so an unauthenticated caller can't test assertions.
	otherTok, _ := other.MintIDJAG("abcdefghijklmnopqrstuvwxyz", gwIssuer, clientID, map[string]any{"aud": []string{gwIssuer},
		"email": "alex@example.com", "resource": docs, "scope": "docs:read", "aud_tenant": "acme-workspace", "exp": other.Now().Unix() + 45})
	now := claudeIss.Now().Unix()
	replayed := mint(nil)
	if status, _ := exchange(replayed); status != 200 {
		t.Fatal(status)
	}
	for name, c := range map[string]struct {
		assertion string
		extra     []string
		want      string
		reason    string // in the gateway's log
	}{
		"issuer of another organization":          {otherTok, nil, "invalid_client", "issuer_unknown"},
		"assertion presented again":               {replayed, nil, "invalid_grant", "replay"},
		"aud not this gateway":                    {mint(map[string]any{"aud": []string{"https://other.example.com"}}), nil, "invalid_client", "aud_mismatch"},
		"aud_tenant of another workspace":         {mint(map[string]any{"aud_tenant": "other-workspace"}), nil, "invalid_client", "aud_tenant_invalid"},
		"no aud_tenant where aud_tenants are set": {mint(map[string]any{"aud_tenant": nil}), nil, "invalid_client", "aud_tenant_invalid"},
		"resource claim not ours":                 {mint(map[string]any{"resource": "https://evil.example.com/mcp"}), nil, "invalid_client", "resource_not_allowed"},
		"resource parameter not ours":             {mint(nil), []string{"resource", "https://evil.example.com/mcp"}, "invalid_client", "resource_mismatch"},
		"client_id claim of another client":       {mint(map[string]any{"client_id": "https://other.example.com/client"}), nil, "invalid_client", "client_mismatch"},
		"email_verified: false":                   {mint(map[string]any{"email_verified": false}), nil, "access_denied", "user_unknown"},
		"address no user has":                     {mint(map[string]any{"email": "mallory@example.com"}), nil, "access_denied", "user_unknown"},
		"expired":                                 {mint(map[string]any{"iat": now - 165, "exp": now - 120}), nil, "invalid_client", "expired"},
	} {
		t.Run(name, func(t *testing.T) {
			before := logBuf.Len()
			status, body := exchangeReplace(t, e.srv.URL, claudeClient, clientID, c.assertion, c.extra...)
			if status < 400 || body["error"] != c.want {
				t.Fatalf("%d %v; want %s", status, body, c.want)
			}
			// Refused for the reason under test, not another one.
			// The reason as a whole token: replay, not replay_unavailable.
			exact := regexp.MustCompile(`(?:^|[\s"(=])` + regexp.QuoteMeta(c.reason) + `(?:[\s")]|$)`)
			if l := logBuf.Since(before); !exact.MatchString(l) {
				t.Fatalf("refused, but not for %s:\n%s", c.reason, l)
			}
		})
	}
}

// email_verified_by_issuer is refused on an issuer that isn't a Claude
// organization's: an identity provider's email may be any address its
// administrators set.
func TestEmailVerifiedByIssuerOnlyForClaude(t *testing.T) {
	y := baseYAML(t) + "identity_providers:\n  - name: okta\n    issuer: https://acme.okta.com\n    keys: {discovery: true}\n" +
		"    trust_email: true\n    email_verified_by_issuer: true\ncimd: {enabled: true, allowed_hosts: [claude.ai]}\n"
	f, err := config.Parse([]byte(y))
	if err == nil {
		_, err = config.Build(context.Background(), f, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}
	if err == nil || !strings.Contains(err.Error(), "only for Claude-issued assertions") {
		t.Fatalf("got %v", err)
	}
}

// syncBuf is a log sink the gateway writes to while the test reads it.
type syncBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Len()
}

func (s *syncBuf) Since(n int) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()[n:]
}

func (s *syncBuf) String() string { return s.Since(0) }

func exchangeCA(t *testing.T, base, clientID, assertion, ca string, kv ...string) (int, map[string]any) {
	t.Helper()
	f := form(assertion, "client_id", clientID, "scope", "docs:read", "resource", docs,
		"client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", "client_assertion", ca)
	for i := 0; i+1 < len(kv); i += 2 {
		f.Set(kv[i], kv[i+1])
	}
	req, _ := http.NewRequest(http.MethodPost, base+"/token", strings.NewReader(f.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var body map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&body)
	return resp.StatusCode, body
}

func exchangeReplace(t *testing.T, base string, cl *mockissuer.Issuer, clientID, assertion string, kv ...string) (int, map[string]any) {
	t.Helper()
	ca, err := cl.MintClientAssertion(clientID, gwIssuer, nil)
	if err != nil {
		t.Fatal(err)
	}
	return exchangeCA(t, base, clientID, assertion, ca, kv...)
}

// exchangeWithout sends no resource parameter.
func exchangeWithout(t *testing.T, base string, cl *mockissuer.Issuer, clientID, assertion string) (int, map[string]any) {
	t.Helper()
	ca, err := cl.MintClientAssertion(clientID, gwIssuer, nil)
	if err != nil {
		t.Fatal(err)
	}
	f := form(assertion, "client_id", clientID, "client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
		"client_assertion", ca)
	req, _ := http.NewRequest(http.MethodPost, base+"/token", strings.NewReader(f.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var body map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&body)
	return resp.StatusCode, body
}

// resignWithTyp and resignWithoutTyp re-sign a JWT's claims with another
// header typ (or none).
func resignWithTyp(t *testing.T, i *mockissuer.Issuer, jwt, typ string) string {
	t.Helper()
	h := i.Header()
	h["typ"] = typ
	return resign(t, i, jwt, h)
}

func resignWithoutTyp(t *testing.T, i *mockissuer.Issuer, jwt string) string {
	t.Helper()
	h := i.Header()
	delete(h, "typ")
	return resign(t, i, jwt, h)
}

func resign(t *testing.T, i *mockissuer.Issuer, jwt string, h map[string]any) string {
	t.Helper()
	claims := claimsOf(t, jwt)
	tok, err := i.Sign(h, claims)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}
