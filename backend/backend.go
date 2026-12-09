// Package backend defines how the gateway turns an authorized request into a
// token from some identity system. Each implementation lives in its own
// subpackage (jwt, vault, entra, upstream) with a fake for tests.
//
// A backend receives only the validated, policy-approved request. It never
// receives the raw Workload Authorization Grant and must never forward it.
package backend

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/cB-Sigma/wag-gateway/wag"
)

// Request is a policy-approved token request.
type Request struct {
	// Grant is the validated grant (claims only; never the raw assertion).
	Grant *wag.Grant
	// Agent identifies the agent.
	Agent wag.AgentKey
	// Registration and Policy name the matched issuer registration and rule.
	Registration string
	Policy       string
	// Resource is the RFC 8707 resource the token is for.
	Resource string
	// Scopes are the granted scopes.
	Scopes []string
	// TTL is the maximum lifetime the policy allows.
	TTL time.Duration
	// Params are backend-specific values from the policy (e.g. a Vault role).
	Params map[string]string
}

// Token is what a backend issues.
type Token struct {
	AccessToken string
	// TokenType is usually "Bearer".
	TokenType string
	// ExpiresIn is the token lifetime. Required.
	ExpiresIn time.Duration
	// Scopes actually granted, if different from the request.
	Scopes []string
	// IssuedTokenType is an RFC 8693 token type URI, if meaningful.
	IssuedTokenType string
	// LifetimeSetDownstream marks tokens whose lifetime the downstream
	// identity system decides (e.g. Entra access tokens live 60-90 minutes)
	// and the gateway cannot shorten. The server then accepts an ExpiresIn
	// beyond the policy TTL and logs it.
	LifetimeSetDownstream bool
}

// Backend issues tokens.
type Backend interface {
	Name() string
	Issue(ctx context.Context, req *Request) (*Token, error)
}

// AudienceReserver is implemented by backends whose own credentials are
// JWTs with a fixed audience (Entra's api://AzureADTokenExchange, an
// upstream's assertion audience). No policy may issue gateway JWTs for such
// an audience, or an agent's access token could double as the gateway's
// credential.
type AudienceReserver interface {
	ReservedAudiences() []string
}

// MaxDownstreamExpiresIn bounds expires_in values read from downstream
// systems before they are converted to durations (avoids overflow).
const MaxDownstreamExpiresIn = 7 * 24 * 3600

// Error is a backend failure. Detail is logged, never returned to callers.
type Error struct {
	// Temporary failures map to temporarily_unavailable (503), others to
	// server_error (500).
	Temporary bool
	// Refused means the downstream system refused this agent; maps to
	// invalid_grant with an administrator-facing description.
	Refused bool
	Err     error
}

func (e *Error) Error() string { return fmt.Sprintf("backend: %v", e.Err) }
func (e *Error) Unwrap() error { return e.Err }

// Temporary wraps err as a temporary failure.
func Temporary(err error) error { return &Error{Temporary: true, Err: err} }

// Refused wraps err as a downstream refusal.
func Refused(err error) error { return &Error{Refused: true, Err: err} }

// ToOAuth maps a backend error to an OAuth error for the caller.
func ToOAuth(err error) *wag.Error {
	var be *Error
	if errors.As(err, &be) {
		switch {
		case be.Refused:
			return &wag.Error{Code: wag.CodeInvalidGrant, Reason: wag.ReasonAgentNotAllowed, Actor: wag.ActorAdministrator,
				Description: "the downstream identity system refused this agent", Err: err}
		case be.Temporary:
			return &wag.Error{Code: wag.CodeTemporarilyUnavailable, Reason: wag.ReasonInternal,
				Description: "the downstream identity system is unavailable; retry later", Err: err}
		}
	}
	return &wag.Error{Code: wag.CodeServerError, Reason: wag.ReasonInternal, Description: "token issuance failed", Err: err}
}

// Fake is a Backend for tests. It records requests and returns Token or Err.
type Fake struct {
	BackendName string
	Token       *Token
	Err         error
	Requests    []*Request
}

// Name implements Backend.
func (f *Fake) Name() string { return f.BackendName }

// Issue implements Backend.
func (f *Fake) Issue(_ context.Context, req *Request) (*Token, error) {
	f.Requests = append(f.Requests, req)
	if f.Err != nil {
		return nil, f.Err
	}
	t := *f.Token
	return &t, nil
}
