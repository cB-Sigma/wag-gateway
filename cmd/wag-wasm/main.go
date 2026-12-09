//go:build js && wasm

// Command wag-wasm is the in-browser Workload Authorization Grant (WAG)
// decoder and verifier of the docs site. It exposes two functions to
// JavaScript and does no network I/O of its own:
//
//	wagInspect(token, audience) -> JSON report (decode + every rule broken)
//	wagVerify(token, jwks, issuer, audience, profile, tenantClaim, tenantValue) -> JSON result
//
// The page supplies the JWK Set (pasted, or fetched by the page when the
// user asks). The token never leaves the page.
package main

import (
	"context"
	"encoding/json"
	"strings"
	"syscall/js"
	"time"

	"github.com/cB-Sigma/wag-gateway/inspect"
	"github.com/cB-Sigma/wag-gateway/wag"
	"github.com/cB-Sigma/wag-gateway/wag/keys"
)

func main() {
	js.Global().Set("wagInspect", js.FuncOf(func(_ js.Value, a []js.Value) any {
		r := inspect.Inspect(arg(a, 0), inspect.Options{Audience: arg(a, 1)})
		return toJSON(r)
	}))
	js.Global().Set("wagVerify", js.FuncOf(func(_ js.Value, a []js.Value) any {
		return toJSON(verify(arg(a, 0), arg(a, 1), arg(a, 2), arg(a, 3), arg(a, 4), arg(a, 5), arg(a, 6)))
	}))
	js.Global().Set("wagReady", true)
	select {}
}

func arg(a []js.Value, i int) string {
	if i >= len(a) || a[i].Type() != js.TypeString {
		return ""
	}
	return strings.TrimSpace(a[i].String())
}

func toJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

type result struct {
	Valid       bool          `json:"valid"`
	Error       string        `json:"error,omitempty"`
	Reason      string        `json:"reason,omitempty"`
	Description string        `json:"description,omitempty"`
	Agent       *wag.AgentKey `json:"agent,omitempty"`
	ExpiresAt   string        `json:"expires_at,omitempty"`
}

func verify(token, jwks, issuer, audience, profile, tenantClaim, tenantValue string) result {
	fail := func(msg string) result { return result{Error: "setup", Description: msg} }
	if token == "" || jwks == "" || issuer == "" || audience == "" {
		return fail("token, JWK Set, issuer and audience are required")
	}
	src, err := keys.NewStatic([]byte(jwks))
	if err != nil {
		return fail("JWK Set: " + err.Error())
	}
	reg := wag.Registration{Name: "page", Issuer: issuer, Keys: src, Profile: wag.Profile(profile),
		Algorithms: []string{"ES256", "ES384", "EdDSA", "RS256", "PS256"}}
	if tenantClaim != "" {
		reg.Tenant = &wag.TenantPin{Claim: tenantClaim, Value: tenantValue}
	}
	v, err := wag.New([]wag.Registration{reg}, wag.Options{Audiences: []string{audience}, DisableReplay: true})
	if err != nil {
		return fail(err.Error())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	g, err := v.Check(ctx, token)
	if err != nil {
		e := wag.AsError(err)
		return result{Error: e.Code, Reason: string(e.Reason), Description: e.ErrorDescription()}
	}
	return result{Valid: true, Agent: &g.Agent, ExpiresAt: g.ExpiresAt.UTC().Format(time.RFC3339)}
}
