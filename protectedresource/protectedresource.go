// Package protectedresource helps resource servers (MCP servers in
// particular) sit behind wag-gateway: it serves RFC 9728 protected resource
// metadata that points clients at the gateway, and verifies the gateway's
// RFC 9068 access tokens.
package protectedresource

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	jwtbackend "github.com/cB-Sigma/wag-gateway/backend/jwt"
	"github.com/cB-Sigma/wag-gateway/wag/keys"
)

// Metadata is an RFC 9728 protected resource metadata document.
type Metadata struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers"`
	ScopesSupported        []string `json:"scopes_supported,omitempty"`
	BearerMethodsSupported []string `json:"bearer_methods_supported,omitempty"`
	ResourceName           string   `json:"resource_name,omitempty"`
}

// MetadataPath returns the well-known path for a resource identifier:
// /.well-known/oauth-protected-resource followed by the resource's path.
func MetadataPath(resource string) (string, error) {
	u, err := url.Parse(resource)
	if err != nil || u.Scheme == "" || u.Host == "" || u.Fragment != "" {
		return "", fmt.Errorf("protectedresource: %q is not an absolute URL without fragment", resource)
	}
	return "/.well-known/oauth-protected-resource" + strings.TrimSuffix(u.EscapedPath(), "/"), nil
}

// MetadataURL returns the absolute metadata URL for a resource.
func MetadataURL(resource string) (string, error) {
	p, err := MetadataPath(resource)
	if err != nil {
		return "", err
	}
	u, _ := url.Parse(resource)
	return u.Scheme + "://" + u.Host + p, nil
}

// Handler serves the metadata document.
func (m Metadata) Handler() http.Handler {
	if m.BearerMethodsSupported == nil {
		m.BearerMethodsSupported = []string{"header"}
	}
	b, _ := json.Marshal(m)
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=300")
		_, _ = w.Write(b)
	})
}

// Verifier checks access tokens issued by wag-gateway's jwt backend.
type Verifier struct {
	// Issuer is the gateway's issuer identifier.
	Issuer string
	// Audiences accepted (this resource's identifiers). Required unless
	// AnyAudience is set.
	Audiences []string
	// AnyAudience skips the audience check; the caller must check
	// Claims.Audience itself.
	AnyAudience bool
	// Keys are the gateway's keys, e.g. keys.NewRemote with the gateway's
	// jwks_uri, or keys.NewStatic.
	Keys keys.Source
	// AcceptPeople also accepts tokens issued for a person (an ID-JAG):
	// Claims.Person and Claims.Act are set and Claims.WAG is nil. Off by
	// default, so a resource server written for agents never sees one.
	AcceptPeople bool
	// Leeway on exp/nbf. Default 30s.
	Leeway time.Duration
	Now    func() time.Time
}

// Errors.
var (
	ErrNoToken      = errors.New("protectedresource: no bearer token")
	ErrInvalidToken = errors.New("protectedresource: invalid token")
)

// Verify validates a token and returns its claims. Every failure wraps
// ErrInvalidToken.
func (v *Verifier) Verify(ctx context.Context, token string) (*jwtbackend.Claims, error) {
	fail := func(msg string, err error) error {
		if err != nil {
			return fmt.Errorf("%w: %s: %w", ErrInvalidToken, msg, err)
		}
		return fmt.Errorf("%w: %s", ErrInvalidToken, msg)
	}
	if v.Keys == nil || v.Issuer == "" || (!v.AnyAudience && len(v.Audiences) == 0) {
		return nil, fail("verifier is not configured (issuer, keys and audiences are required)", nil)
	}
	if len(token) > 16<<10 || strings.Count(token, ".") != 2 {
		return nil, fail("not a compact JWS", nil)
	}
	jws, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.ES256, jose.EdDSA})
	if err != nil || len(jws.Signatures) != 1 {
		return nil, fail("malformed", err)
	}
	h := jws.Signatures[0].Protected
	if typ, _ := h.ExtraHeaders[jose.HeaderType].(string); !strings.EqualFold(strings.TrimPrefix(strings.ToLower(typ), "application/"), jwtbackend.TypAccessToken) {
		return nil, fail("typ is not at+jwt", nil)
	}
	if _, crit := h.ExtraHeaders["crit"]; crit {
		return nil, fail("crit not supported", nil)
	}
	ks, err := v.Keys.Keys(ctx, h.KeyID)
	if err != nil {
		return nil, fail("keys unavailable", err)
	}
	var payload []byte
	for _, k := range ks {
		if k.KeyID != h.KeyID || (k.Algorithm != "" && k.Algorithm != h.Algorithm) {
			continue
		}
		if p, err := jws.Verify(k.Key); err == nil {
			payload = p
			break
		}
	}
	if payload == nil {
		return nil, fail("signature", nil)
	}
	var c jwtbackend.Claims
	dec := json.NewDecoder(strings.NewReader(string(payload)))
	if err := dec.Decode(&c); err != nil {
		return nil, fail("claims", err)
	}
	now := time.Now
	if v.Now != nil {
		now = v.Now
	}
	leeway := v.Leeway
	if leeway == 0 {
		leeway = 30 * time.Second
	}
	t := now()
	switch {
	case c.Issuer != v.Issuer:
		return nil, fail("issuer", nil)
	case c.ExpiresAt == 0 || !t.Before(time.Unix(c.ExpiresAt, 0).Add(leeway)):
		return nil, fail("expired", nil)
	case c.NotBefore != 0 && time.Unix(c.NotBefore, 0).After(t.Add(leeway)):
		return nil, fail("not yet valid", nil)
	case c.Subject == "":
		return nil, fail("missing subject", nil)
	case c.WAG != nil && c.Person != nil:
		return nil, fail("token is for both an agent and a person", nil)
	case c.WAG != nil:
		if c.WAG.Issuer == "" || c.WAG.Subject == "" || c.Act != nil {
			return nil, fail("missing agent subject", nil)
		}
	case c.Person != nil:
		if !v.AcceptPeople {
			return nil, fail("token is for a person; this resource accepts agents only", nil)
		}
		if c.Person.User == "" || c.Person.User != c.Subject || c.Person.ClientID == "" || c.ClientID != c.Person.ClientID ||
			c.Act == nil || c.Act.Subject != c.Person.ClientID {
			return nil, fail("inconsistent person claims", nil)
		}
	default:
		return nil, fail("token names neither an agent nor a person", nil)
	}
	if !v.AnyAudience {
		ok := false
		for _, a := range v.Audiences {
			if a == c.Audience {
				ok = true
			}
		}
		if !ok {
			return nil, fail("audience", nil)
		}
	}
	return &c, nil
}

type ctxKey struct{}

// FromContext returns the claims stored by Middleware.
func FromContext(ctx context.Context) (*jwtbackend.Claims, bool) {
	c, ok := ctx.Value(ctxKey{}).(*jwtbackend.Claims)
	return c, ok
}

// Middleware requires a valid bearer token. On failure it answers 401 with
// a WWW-Authenticate challenge naming the metadata URL (RFC 9728 section 5.1),
// which is how MCP clients discover the authorization server.
func Middleware(v *Verifier, metadataURL string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		challenge := `Bearer resource_metadata="` + metadataURL + `"`
		auth := r.Header.Get("Authorization")
		scheme, tok, ok := strings.Cut(auth, " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") || tok == "" {
			w.Header().Set("WWW-Authenticate", challenge)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		c, err := v.Verify(r.Context(), strings.TrimSpace(tok))
		if err != nil {
			w.Header().Set("WWW-Authenticate", challenge+`, error="invalid_token"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, c)))
	})
}
