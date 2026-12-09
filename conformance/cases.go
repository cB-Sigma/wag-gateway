package conformance

import (
	"context"
	"strings"
	"time"

	"github.com/cB-Sigma/wag-gateway/mockissuer"
)

// grantCase sends one signed grant and checks the outcome. want is nil for
// success or a list of acceptable error codes.
func grantCase(header, claims map[string]any, issuer func(e *env) *mockissuer.Issuer, want []string, extra ...string) func(context.Context, *env) (bool, string) {
	return func(ctx context.Context, e *env) (bool, string) {
		iss := e.wip
		if issuer != nil {
			iss = issuer(e)
		}
		a, err := e.sign(iss, header, claims)
		if err != nil {
			return false, "signing: " + err.Error()
		}
		r, err := e.post(ctx, e.request(a, extra...))
		if err != nil {
			return false, err.Error()
		}
		if want == nil {
			return expectOK(r)
		}
		return expectError(r, want...)
	}
}

var invalidGrant = []string{"invalid_grant"}

// Cases returns the suite in execution order. IDs are stable.
func Cases() []Case {
	now := func() int64 { return time.Now().Unix() }
	cases := []Case{
		{ID: "valid", Description: "a valid grant for an allowed resource yields an access token, no refresh token",
			run: grantCase(nil, nil, nil, nil)},
		{ID: "unseen-agent", Description: "a previously unseen agent (new sub) is accepted without registration", Tags: []string{"oktadev:unseen-agent"},
			run: grantCase(nil, nil, nil, nil)},
		{ID: "aud-string", Description: "aud as a single string is accepted",
			run: func(ctx context.Context, e *env) (bool, string) {
				return grantCase(nil, map[string]any{"aud": e.t.Audience}, nil, nil)(ctx, e)
			}},
		{ID: "typ-missing", Description: "a grant without typ is refused", Tags: []string{"oktadev:wrong-typ"},
			run: grantCase(map[string]any{"typ": nil}, nil, nil, invalidGrant)},
		{ID: "typ-jwt", Description: "typ JWT is refused (must be oauth-wag+jwt)", Tags: []string{"oktadev:wrong-typ"},
			run: grantCase(map[string]any{"typ": "JWT"}, nil, nil, invalidGrant)},
		{ID: "alg-none", Description: "alg none is refused",
			run: grantCase(map[string]any{"alg": "none"}, nil, nil, invalidGrant)},
		{ID: "alg-hs256", Description: "HS256 keyed with the issuer's public key is refused",
			run: grantCase(map[string]any{"alg": "HS256"}, nil, nil, invalidGrant)},
		{ID: "untrusted-issuer", Description: "a grant from an issuer the server does not trust is refused", Tags: []string{"oktadev:untrusted-issuer"},
			run: grantCase(nil, nil, func(e *env) *mockissuer.Issuer { return e.other }, invalidGrant)},
		{ID: "tampered-signature", Description: "a grant whose payload was changed after signing is refused", Tags: []string{"oktadev:tampered-signature"},
			run: func(ctx context.Context, e *env) (bool, string) {
				a, _ := e.sign(e.wip, nil, nil)
				b, _ := e.sign(e.wip, nil, nil)
				pa, pb := strings.Split(a, "."), strings.Split(b, ".")
				r, err := e.post(ctx, e.request(pa[0]+"."+pb[1]+"."+pa[2]))
				if err != nil {
					return false, err.Error()
				}
				return expectError(r, invalidGrant...)
			}},
		{ID: "unregistered-key", Description: "a grant signed by a key the issuer never published is refused", Tags: []string{"oktadev:unregistered-key"},
			run: func(ctx context.Context, e *env) (bool, string) {
				kid, err := e.wip.AddUnlistedKey("ES256")
				if err != nil {
					return false, err.Error()
				}
				return grantCase(map[string]any{"kid": kid}, nil, nil, invalidGrant)(ctx, e)
			}},
		{ID: "aud-mismatch", Description: "a grant for another authorization server is refused", Tags: []string{"oktadev:wrong-audience"},
			run: grantCase(nil, map[string]any{"aud": []string{"https://other-as.invalid"}}, nil, invalidGrant)},
		{ID: "aud-array-two", Description: "aud with more than one value is refused",
			run: func(ctx context.Context, e *env) (bool, string) {
				return grantCase(nil, map[string]any{"aud": []string{e.t.Audience, "https://other-as.invalid"}}, nil, invalidGrant)(ctx, e)
			}},
		{ID: "expired", Description: "an expired grant is refused", Tags: []string{"oktadev:expired"},
			run: func(ctx context.Context, e *env) (bool, string) {
				return grantCase(nil, map[string]any{"iat": now() - 300, "nbf": now() - 300, "exp": now() - 240}, nil, invalidGrant)(ctx, e)
			}},
		{ID: "not-yet-valid", Description: "a grant whose nbf is in the future is refused",
			run: func(ctx context.Context, e *env) (bool, string) {
				return grantCase(nil, map[string]any{"iat": now(), "nbf": now() + 300, "exp": now() + 330}, nil, invalidGrant)(ctx, e)
			}},
		{ID: "lifetime-too-long", Description: "a grant valid for an hour is refused",
			run: func(ctx context.Context, e *env) (bool, string) {
				return grantCase(nil, map[string]any{"exp": now() + 3600}, nil, invalidGrant)(ctx, e)
			}},
		{ID: "missing-jti", Description: "a grant without jti is refused", Tags: []string{"oktadev:missing-jti"},
			run: grantCase(nil, map[string]any{"jti": nil}, nil, invalidGrant)},
		{ID: "missing-sub", Description: "a grant without sub is refused",
			run: grantCase(nil, map[string]any{"sub": nil}, nil, invalidGrant)},
		{ID: "cnf-present", Description: "a grant with cnf is refused until proof of possession is specified",
			run: grantCase(nil, map[string]any{"cnf": map[string]any{"jkt": "x"}}, nil, invalidGrant)},
		{ID: "replay", Description: "presenting the same grant twice is refused the second time", Tags: []string{"oktadev:replayed-assertion"},
			run: func(ctx context.Context, e *env) (bool, string) {
				a, _ := e.sign(e.wip, nil, nil)
				r, err := e.post(ctx, e.request(a))
				if err != nil {
					return false, err.Error()
				}
				if ok, d := expectOK(r); !ok {
					return false, "first presentation: " + d
				}
				r, err = e.post(ctx, e.request(a))
				if err != nil {
					return false, err.Error()
				}
				return expectError(r, invalidGrant...)
			}},
		{ID: "tenant-mismatch", Description: "a grant for another tenant of a shared issuer is refused",
			run: func(ctx context.Context, e *env) (bool, string) {
				return grantCase(nil, map[string]any{e.t.TenantClaim: "some-other-tenant"}, nil, invalidGrant)(ctx, e)
			}},
		{ID: "no-resource", Description: "a request without resource is refused", Tags: []string{"oktadev:no-resource"},
			run: grantCase(nil, nil, nil, []string{"invalid_target", "invalid_request"}, "resource", "\x00delete")},
		{ID: "resource-not-allowed", Description: "a request for a resource the agent may not use is refused",
			run: func(ctx context.Context, e *env) (bool, string) {
				return grantCase(nil, nil, nil, []string{"invalid_target"}, "resource", e.t.DisallowedResource)(ctx, e)
			}},
		{ID: "scope-not-allowed", Description: "a request for a scope the agent may not have is refused",
			run: func(ctx context.Context, e *env) (bool, string) {
				return grantCase(nil, nil, nil, []string{"invalid_scope"}, "scope", e.t.DisallowedScope)(ctx, e)
			}},
		{ID: "wrong-grant-type", Description: "another grant_type is refused",
			run: func(ctx context.Context, e *env) (bool, string) {
				a, _ := e.sign(e.wip, nil, nil)
				r, err := e.post(ctx, e.request(a, "grant_type", "client_credentials"))
				if err != nil {
					return false, err.Error()
				}
				return expectError(r, "unsupported_grant_type", "invalid_request", "invalid_client")
			}},
	}
	// ID-JAG cases run before the key rotation, which changes the issuer's key.
	cases = append(cases, idjagCases()...)
	return append(cases, Case{ID: "kid-rotation", Description: "after the issuer rotates its key, a grant signed with the new kid is accepted",
		run: func(ctx context.Context, e *env) (bool, string) {
			if _, err := e.wip.Rotate(true); err != nil {
				return false, err.Error()
			}
			// Servers rate-limit refetches; retry for up to a minute.
			var detail string
			deadline := time.Now().Add(65 * time.Second)
			for time.Now().Before(deadline) {
				ok, d := grantCase(nil, nil, nil, nil)(ctx, e)
				if ok {
					return true, ""
				}
				detail = d
				select {
				case <-ctx.Done():
					return false, ctx.Err().Error()
				case <-time.After(5 * time.Second):
				}
			}
			return false, detail
		}})
}
