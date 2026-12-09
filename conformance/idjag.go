package conformance

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/cB-Sigma/wag-gateway/mockissuer"
)

// IDJAGTarget enables the ID-JAG cases: the server trusts IdP (a mock
// issuer other than the workload identity provider) as an enterprise
// identity provider, links Subject to a local user, and lets the
// client_secret_basic client ClientID (ClientSecret) act for that person at
// Resource.
type IDJAGTarget struct {
	IDP          *mockissuer.Issuer
	Subject      string
	ClientID     string
	ClientSecret string
	Resource     string
}

// idjag signs an ID-JAG for the configured person and client; overrides
// with nil values delete a claim, header overrides likewise.
func (e *env) idjag(header, overrides map[string]any) (string, error) {
	it := e.t.IDJAG
	now := time.Now()
	c := map[string]any{
		"iss": it.IDP.IssuerURL(), "sub": it.Subject, "aud": e.t.Audience, "client_id": it.ClientID,
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "jti": fmt.Sprintf("idjag-%d-%d", now.UnixNano(), e.next()),
		"resource": it.Resource,
	}
	for k, v := range overrides {
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
	}
	h := it.IDP.Header()
	h["typ"] = "oauth-id-jag+jwt"
	for k, v := range header {
		if v == nil {
			delete(h, k)
		} else {
			h[k] = v
		}
	}
	return it.IDP.Sign(h, c)
}

func (e *env) next() int { e.n++; return e.n }

// postClient sends an ID-JAG token request with HTTP Basic client
// authentication (user "" sends none).
func (e *env) postClient(ctx context.Context, user, pass, assertion string, extra ...string) (*response, error) {
	v := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {assertion}}
	for i := 0; i+1 < len(extra); i += 2 {
		v.Set(extra[i], extra[i+1])
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.t.TokenEndpoint, strings.NewReader(v.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if user != "" {
		req.SetBasicAuth(url.QueryEscape(user), url.QueryEscape(pass))
	}
	return e.do(req)
}

// idjagCase signs an ID-JAG (with header and claim overrides) and presents
// it with the configured client's credentials unless creds says otherwise.
func idjagCase(header, claims map[string]any, creds func(e *env) (string, string), want []string, extra ...string) func(context.Context, *env) (bool, string) {
	return func(ctx context.Context, e *env) (bool, string) {
		a, err := e.idjag(header, claims)
		if err != nil {
			return false, "signing: " + err.Error()
		}
		user, pass := e.t.IDJAG.ClientID, e.t.IDJAG.ClientSecret
		if creds != nil {
			user, pass = creds(e)
		}
		r, err := e.postClient(ctx, user, pass, a, extra...)
		if err != nil {
			return false, err.Error()
		}
		if want == nil {
			return expectOK(r)
		}
		return expectError(r, want...)
	}
}

func idjagCases() []Case {
	now := func() int64 { return time.Now().Unix() }
	noCreds := func(*env) (string, string) { return "", "" }
	return []Case{
		{ID: "idjag-valid", Description: "ID-JAG: a valid grant presented by its authenticated client yields an access token",
			run: idjagCase(nil, nil, nil, nil)},
		{ID: "idjag-no-client-auth", Description: "ID-JAG: a request without client authentication is refused",
			run: idjagCase(nil, nil, noCreds, []string{"invalid_client"})},
		{ID: "idjag-wrong-secret", Description: "ID-JAG: a wrong client secret is refused",
			run: idjagCase(nil, nil, func(e *env) (string, string) { return e.t.IDJAG.ClientID, e.t.IDJAG.ClientSecret + "x" }, []string{"invalid_client"})},
		{ID: "idjag-client-mismatch", Description: "ID-JAG: a grant issued to another client is refused",
			run: idjagCase(nil, map[string]any{"client_id": "some-other-client"}, nil, invalidGrant)},
		{ID: "idjag-typ-jwt", Description: "ID-JAG: typ JWT is refused (must be oauth-id-jag+jwt)",
			run: idjagCase(map[string]any{"typ": "JWT"}, nil, nil, invalidGrant)},
		{ID: "idjag-typ-wag", Description: "ID-JAG: an identity assertion carrying the WAG typ is refused",
			run: idjagCase(map[string]any{"typ": "oauth-wag+jwt"}, nil, nil, invalidGrant)},
		{ID: "idjag-aud-mismatch", Description: "ID-JAG: a grant for another authorization server is refused",
			run: idjagCase(nil, map[string]any{"aud": "https://other-as.invalid"}, nil, invalidGrant)},
		{ID: "idjag-expired", Description: "ID-JAG: an expired grant is refused",
			run: func(ctx context.Context, e *env) (bool, string) {
				return idjagCase(nil, map[string]any{"iat": now() - 600, "exp": now() - 300}, nil, invalidGrant)(ctx, e)
			}},
		{ID: "idjag-cnf", Description: "ID-JAG: a grant with cnf is refused",
			run: idjagCase(nil, map[string]any{"cnf": map[string]any{"jkt": "x"}}, nil, invalidGrant)},
		{ID: "idjag-unknown-person", Description: "ID-JAG: a person the server has not linked is refused",
			run: func(ctx context.Context, e *env) (bool, string) {
				return idjagCase(nil, map[string]any{"sub": fmt.Sprintf("unlinked-%d", time.Now().UnixNano())}, nil,
					[]string{"access_denied", "invalid_grant"})(ctx, e)
			}},
		{ID: "idjag-actor-token", Description: "ID-JAG: actor_token is refused",
			run: idjagCase(nil, nil, nil, []string{"invalid_request"}, "actor_token", "x", "actor_token_type", "urn:ietf:params:oauth:token-type:jwt")},
		{ID: "idjag-bad-signature", Description: "ID-JAG: a grant whose payload was changed after signing is refused",
			run: func(ctx context.Context, e *env) (bool, string) {
				a, err := e.idjag(nil, nil)
				if err != nil {
					return false, "signing: " + err.Error()
				}
				b, err := e.idjag(nil, map[string]any{"sub": "someone-else"})
				if err != nil {
					return false, "signing: " + err.Error()
				}
				pa, pb := strings.Split(a, "."), strings.Split(b, ".")
				it := e.t.IDJAG
				r, err := e.postClient(ctx, it.ClientID, it.ClientSecret, pa[0]+"."+pb[1]+"."+pa[2])
				if err != nil {
					return false, err.Error()
				}
				return expectError(r, invalidGrant...)
			}},
		{ID: "idjag-other-issuers-key", Description: "ID-JAG: a grant naming the identity provider but signed with the agent issuer's key is refused",
			run: func(ctx context.Context, e *env) (bool, string) {
				it := e.t.IDJAG
				now := time.Now()
				h := e.wip.Header()
				h["typ"] = "oauth-id-jag+jwt"
				a, err := e.wip.Sign(h, map[string]any{"iss": it.IDP.IssuerURL(), "sub": it.Subject, "aud": e.t.Audience,
					"client_id": it.ClientID, "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
					"jti": fmt.Sprintf("idjag-x-%d", now.UnixNano()), "resource": it.Resource})
				if err != nil {
					return false, err.Error()
				}
				r, err := e.postClient(ctx, it.ClientID, it.ClientSecret, a)
				if err != nil {
					return false, err.Error()
				}
				return expectError(r, invalidGrant...)
			}},
		{ID: "idjag-alg-none", Description: "ID-JAG: alg none is refused",
			run: idjagCase(map[string]any{"alg": "none"}, nil, nil, invalidGrant)},
		{ID: "idjag-replay", Description: "ID-JAG: presenting the same grant twice is refused the second time",
			run: func(ctx context.Context, e *env) (bool, string) {
				a, err := e.idjag(nil, nil)
				if err != nil {
					return false, err.Error()
				}
				it := e.t.IDJAG
				r, err := e.postClient(ctx, it.ClientID, it.ClientSecret, a)
				if err != nil {
					return false, err.Error()
				}
				if ok, d := expectOK(r); !ok {
					return false, "first presentation: " + d
				}
				r, err = e.postClient(ctx, it.ClientID, it.ClientSecret, a)
				if err != nil {
					return false, err.Error()
				}
				return expectError(r, invalidGrant...)
			}},
	}
}
