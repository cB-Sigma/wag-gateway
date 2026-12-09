package wag

// ID-JAG: Identity Assertion JWT Authorization Grants
// (draft-ietf-oauth-identity-assertion-authz-grant-06, as profiled by MCP
// Enterprise-Managed Authorization). An enterprise identity provider issues
// one to a client after single sign-on: "this client may act for this person
// at that authorization server". The client presents it at the token endpoint
// with client authentication.
//
// Verification is github.com/cB-Sigma/oauth-wag/go/idjag, the reference
// implementation of the oauth-wag ID-JAG contract. This file holds what the
// gateway adds around it: Dispatch (grants are told apart from WAGs only by
// typ), the shared constants, and FromIDJAG, which turns that package's
// refusals into this package's Error.

import (
	"errors"
	"time"

	owwag "github.com/cB-Sigma/oauth-wag/go/wag"
)

// ID-JAG constants.
const (
	TypIDJAG = "oauth-id-jag+jwt"
	// GrantProfileIDJAG is advertised in authorization_grant_profiles_supported.
	GrantProfileIDJAG = "urn:ietf:params:oauth:grant-profile:id-jag"
	// DefaultIDJAGMaxLifetime bounds exp - iat unless a registration overrides it.
	DefaultIDJAGMaxLifetime = 300 * time.Second
	// MaxAssertionLifetimeCap is the largest max_assertion_lifetime the
	// gateway accepts, for WAGs and ID-JAGs.
	MaxAssertionLifetimeCap = time.Hour
	// MaxClientAssertionJTI bounds a client assertion's jti (bytes).
	MaxClientAssertionJTI = 256
	// MaxSubjectBytes bounds an ID-JAG's sub, as for WAGs.
	MaxSubjectBytes = 1024
	// ReasonRateLimited: too many requests; retry later.
	ReasonRateLimited Reason = "rate_limited"
)

// Additional OAuth error codes and reasons used by ID-JAG.
const (
	CodeInvalidClient = "invalid_client"
	CodeAccessDenied  = "access_denied"

	ReasonActorTokenUnsupported Reason = "actor_token_unsupported"
	ReasonDPoPUnsupported       Reason = "dpop_unsupported"
	ReasonClientAuthRequired    Reason = "client_auth_required"
	ReasonClientMismatch        Reason = "client_mismatch"
	ReasonClientNotAllowed      Reason = "client_not_allowed"
	ReasonResourceMismatch      Reason = "resource_mismatch"

	// ActorClient: the calling client sent a bad request.
	ActorClient Actor = "client"
)

// Dispatch tells grant kinds apart by typ only: "wag" for oauth-wag+jwt (and
// a JWT typ or none, which only the Claude Tag profile accepts), "idjag" for
// oauth-id-jag+jwt, "none" for anything else, including input that is not a
// strictly well-formed compact JWS. It never verifies anything.
func Dispatch(assertion string) string {
	h, _, err := decode(assertion)
	if err != nil {
		return "none"
	}
	switch {
	case h.typOK:
		return "wag"
	case h.typNorm == TypIDJAG:
		return "idjag"
	default:
		return "none"
	}
}

// FromIDJAG converts a refusal from the oauth-wag idjag (or cimd) package to
// an *Error, worded for an identity provider rather than an agent platform.
// Other errors are returned unchanged.
func FromIDJAG(err error) error {
	var oe *owwag.Error
	if !errors.As(err, &oe) {
		return err
	}
	e := &Error{Code: oe.Code, Reason: Reason(oe.Reason), Actor: Actor(oe.Actor), Description: oe.Description,
		Err: oe.Err, HTTPStatus: oe.HTTPStatus, idjag: true}
	if e.HTTPStatus >= 500 {
		e.Actor = ActorNone // "retry later" needs no one to correct anything
	}
	return e
}

// IDJAGGrantError is an invalid_grant refusal of an ID-JAG's content, for the
// identity provider to correct.
func IDJAGGrantError(r Reason, desc string) *Error {
	return &Error{Code: CodeInvalidGrant, Reason: r, Actor: ActorPlatform, Description: desc, idjag: true}
}
