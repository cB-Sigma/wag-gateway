package wag

import (
	"errors"
	"fmt"
)

// OAuth error codes used by this package and the gateway.
const (
	CodeInvalidRequest         = "invalid_request"
	CodeInvalidGrant           = "invalid_grant"
	CodeInvalidScope           = "invalid_scope"
	CodeInvalidTarget          = "invalid_target"
	CodeUnsupportedGrantType   = "unsupported_grant_type"
	CodeServerError            = "server_error"
	CodeTemporarilyUnavailable = "temporarily_unavailable"
)

// Actor says who has to act to resolve a refusal (draft section 7).
type Actor string

// Actors.
const (
	// ActorPlatform: the assertion is invalid; the agent platform must fix it.
	ActorPlatform Actor = "platform"
	// ActorAdministrator: trust or policy is missing at this authorization
	// server; its administrator must act.
	ActorAdministrator Actor = "administrator"
	// ActorNone: a transient condition; retry later.
	ActorNone Actor = ""
)

// Error is a refusal with an OAuth error code.
type Error struct {
	// Code is the OAuth error code, e.g. invalid_grant.
	Code string
	// Description is safe to return to the caller as error_description.
	Description string
	// Actor says who must act.
	Actor Actor
	// Err is an internal cause for logs only. It may contain detail that
	// should not be returned to an unauthenticated caller.
	Err error
}

func (e *Error) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("%s: %s: %v", e.Code, e.Description, e.Err)
	}
	return e.Code + ": " + e.Description
}

func (e *Error) Unwrap() error { return e.Err }

// ErrorDescription returns Description prefixed with who must act, suitable
// for the error_description response parameter.
func (e *Error) ErrorDescription() string {
	switch e.Actor {
	case ActorPlatform:
		return e.Description + " (the agent platform must correct the assertion)"
	case ActorAdministrator:
		return e.Description + " (an administrator of this authorization server must act)"
	default:
		return e.Description
	}
}

// AsError extracts an *Error from err, or wraps err as a server_error.
func AsError(err error) *Error {
	var e *Error
	if errors.As(err, &e) {
		return e
	}
	return &Error{Code: CodeServerError, Description: "internal error", Err: err}
}

func platformErr(desc string, cause error) *Error {
	return &Error{Code: CodeInvalidGrant, Description: desc, Actor: ActorPlatform, Err: cause}
}

func adminErr(desc string, cause error) *Error {
	return &Error{Code: CodeInvalidGrant, Description: desc, Actor: ActorAdministrator, Err: cause}
}

func unavailableErr(desc string, cause error) *Error {
	return &Error{Code: CodeTemporarilyUnavailable, Description: desc, Err: cause}
}
