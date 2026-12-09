// Package backend defines how the gateway turns an authorized request into a
// token from some identity system. Each implementation lives in its own
// subpackage (jwt, vault, entra, upstream) with a fake for tests.
//
// A backend receives only the validated, policy-approved request. It never
// receives the raw Workload Authorization Grant and must never forward it.
package backend

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/cB-Sigma/wag-gateway/wag"
)

// Person is the person an ID-JAG names, linked to a local user, and the
// client acting for them.
type Person struct {
	// User is the local user name from the link table.
	User string
	// IdentityProvider is the configured identity provider (registration);
	// Issuer, Tenant and Subject identify the person there.
	IdentityProvider string
	Issuer           string
	Tenant           string
	Subject          string
	// ClientID is the authenticated OAuth client acting for the person.
	ClientID string
	// SSHPrincipals are the user's SSH certificate principals.
	SSHPrincipals []string
	// EmailLink is the keyed id of the email link the person was resolved
	// through (people.Directory.EmailLinkID), or "" when linked by subject; recorded
	// so the link can be re-checked without carrying the address.
	EmailLink string
}

// Request is a policy-approved token request: for an agent (Grant and Agent
// set, Person nil) or for a person (Person set, Grant nil). Only backends
// that implement PeopleSupporter receive person requests.
type Request struct {
	// Person is set for an ID-JAG request.
	Person *Person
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
	// SubjectToken is the person's own Entra access token, set only for a
	// token exchange by a person signed in with Entra, and only for a backend
	// that implements SubjectTokenUser (the Entra on-behalf-of backend). It is
	// a bearer credential: never log, store or forward it anywhere but Entra.
	SubjectToken string
	// SubjectTokenExpiry is the subject token's exp.
	SubjectTokenExpiry time.Time
	// SubjectTokenAzp is the Entra application that obtained the subject
	// token (its azp).
	SubjectTokenAzp string
}

// SubjectTokenUser is implemented by backends that need the person's own
// Entra access token (on-behalf-of). OBOTarget names the Entra issuer
// (<authority>/<tenant>/v2.0) and the application whose tokens it can
// exchange; only policies for that Entra tenant entry may use the backend.
type SubjectTokenUser interface {
	UsesSubjectToken() bool
	OBOTarget() (issuer, appID string)
}

// UsesSubjectToken reports whether b needs Request.SubjectToken.
func UsesSubjectToken(b Backend) bool {
	u, ok := b.(SubjectTokenUser)
	return ok && u.UsesSubjectToken()
}

// PeopleOnly is implemented by backends that issue tokens only for people;
// no policy for agents may use them.
type PeopleOnly interface {
	PeopleOnly() bool
}

// ClaimsChallenge is a downstream refusal that the person can resolve by
// signing in again with additional claims (Entra Conditional Access: MFA,
// sign-in frequency, authentication context). The server relays it to the
// client as HTTP 401 with WWW-Authenticate: Bearer error="insufficient_claims".
type ClaimsChallenge struct {
	// Claims is the claims request, compact JSON.
	Claims string
	// AuthorizationURI is where the client signs the person in again.
	AuthorizationURI string
	// Err is the downstream error, for the log.
	Err error
}

func (c *ClaimsChallenge) Error() string { return fmt.Sprintf("backend: claims challenge: %v", c.Err) }
func (c *ClaimsChallenge) Unwrap() error { return c.Err }

// Header returns the WWW-Authenticate value: the claims request base64
// encoded (standard alphabet, padded) as Microsoft's claims challenge format
// specifies, so it needs no quoting.
func (c *ClaimsChallenge) Header() string {
	h := `Bearer error="insufficient_claims", claims="` + base64.StdEncoding.EncodeToString([]byte(c.Claims)) + `"`
	if c.AuthorizationURI != "" && !strings.ContainsAny(c.AuthorizationURI, "\\\"\r\n") {
		h += `, authorization_uri="` + c.AuthorizationURI + `"`
	}
	return h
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
	// Principal names the downstream identity the token acts as (e.g. a
	// service account), for the audit log only; never a secret.
	Principal string
	// LifetimeSetDownstream marks tokens whose lifetime the downstream
	// identity system decides (e.g. Entra access tokens live 60-90 minutes)
	// and the gateway cannot shorten. The server then accepts an ExpiresIn
	// beyond the policy TTL and logs it.
	LifetimeSetDownstream bool
	// DownstreamRequestID correlates the issuance with the downstream
	// system's logs (Entra's correlation id), for the audit log only.
	DownstreamRequestID string
	// Extra holds additional members for the token response (for example
	// aws_credentials). Keys must not collide with the standard members
	// (access_token, token_type, expires_in, scope, issued_token_type); the
	// server drops any that do.
	Extra map[string]any
}

// ErrNotAgent is returned by AgentSubject and AgentClaims for a request
// that is not for an agent (a person's, or one without a grant).
var ErrNotAgent = errors.New("backend: not an agent request")

func checkAgent(req *Request) error {
	if req == nil || req.Grant == nil || req.Person != nil {
		return ErrNotAgent
	}
	return nil
}

// AgentClaims returns the claims a backend's per-agent JWT carries to
// describe the agent: the prefixed subject is set by the caller, these
// record where it came from and which policy admitted it. It refuses a
// request that is not for an agent.
func AgentClaims(req *Request) (map[string]any, error) {
	if err := checkAgent(req); err != nil {
		return nil, err
	}
	g := req.Grant
	c := map[string]any{
		"wag_iss": req.Agent.Issuer, "wag_sub": req.Agent.Subject,
		"wag_registration": req.Registration, "wag_policy": req.Policy, "wag_resource": req.Resource,
	}
	for k, v := range map[string]string{"wag_tenant": req.Agent.Tenant, "wag_workspace": g.Workspace,
		"wag_agent_id": g.AgentID, "wag_aud_tenant": g.AudTenant} {
		if v != "" {
			c[k] = v
		}
	}
	return c, nil
}

// AgentSubject is the subject of every per-agent JWT the gateway signs for a
// downstream system: "<registration>:<agent sub>". The registration prefix
// keeps agents of different registrations apart even if their subjects match.
// It refuses a request that is not for an agent.
func AgentSubject(req *Request) (string, error) {
	if err := checkAgent(req); err != nil {
		return "", err
	}
	return req.Registration + ":" + req.Agent.Subject, nil
}

// PersonSubjectPrefix starts PersonSubject. '@' never appears in a
// registration, identity provider or user name, so a person's subject is
// never an agent's "<registration>:<agent sub>".
const PersonSubjectPrefix = "person@"

// PersonSubject is the subject of a per-person JWT the gateway signs for a
// downstream system that also trusts its per-agent JWTs by subject (AWS):
// "person@<identity provider>:<user>". Neither the identity provider name
// nor the user name contains ':' or '@'.
func PersonSubject(p *Person) string { return PersonSubjectPrefix + p.IdentityProvider + ":" + p.User }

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

// PeopleSupporter is implemented by backends that can issue tokens for a
// person (an ID-JAG request, Request.Person set). Policies for people may
// only use such backends.
type PeopleSupporter interface {
	SupportsPeople() bool
}

// SupportsPeople reports whether b accepts person requests.
func SupportsPeople(b Backend) bool {
	ps, ok := b.(PeopleSupporter)
	return ok && ps.SupportsPeople()
}

// DownstreamLifetimer is implemented by backends whose tokens' lifetime the
// downstream identity system may set (Token.LifetimeSetDownstream).
type DownstreamLifetimer interface {
	LifetimeSetDownstream() bool
}

// LifetimeSetDownstream reports whether b's tokens may have a lifetime set
// downstream, beyond the policy's token_ttl.
func LifetimeSetDownstream(b Backend) bool {
	d, ok := b.(DownstreamLifetimer)
	return ok && d.LifetimeSetDownstream()
}

// PolicyChecker is implemented by backends that validate, at configuration
// time, the policies that use them (their params and token_ttl).
type PolicyChecker interface {
	CheckPolicy(policy string, ttl time.Duration, params map[string]string) error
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
	// A backend may refuse with a specific OAuth error (e.g. invalid_scope).
	var we *wag.Error
	if errors.As(err, &we) {
		return we
	}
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
