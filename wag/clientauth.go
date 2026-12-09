package wag

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cB-Sigma/wag-gateway/wag/keys"
)

// ClientAssertionType is the client_assertion_type of RFC 7523 section 2.2
// (private_key_jwt).
const ClientAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

// TypClientAuthentication is the typ draft-ietf-oauth-rfc7523bis
// recommends for client assertions.
const TypClientAuthentication = "client-authentication+jwt"

// Reasons for client authentication.
const (
	ReasonClientAuthFailed      Reason = "client_auth_failed"
	ReasonClientAuthUnavailable Reason = "client_auth_unavailable"
	// ReasonUserUnknown: the person is not linked to a local user.
	ReasonUserUnknown Reason = "user_unknown"
)

// DefaultClientAssertionLifetime bounds how far in the future a client
// assertion's exp may be.
const DefaultClientAssertionLifetime = 5 * time.Minute

// MaxClientAssertionLifetime caps ClientAssertionOptions.MaxLifetime.
const MaxClientAssertionLifetime = 15 * time.Minute

// ClientKeys are a private_key_jwt client's verification keys.
type ClientKeys struct {
	Keys keys.Source
	// Algorithms the client may sign with. Required.
	Algorithms []string
}

// ClientAssertionOptions configure VerifyClientAssertion.
type ClientAssertionOptions struct {
	// Audiences holds exactly one value: this server's issuer identifier.
	// rfc7523bis forbids the token endpoint URL here.
	Audiences []string
	// MaxLifetime bounds exp - now (and exp - iat). Default 5m.
	MaxLifetime time.Duration
	ClockSkew   time.Duration // default 10s
	// Replay makes each (client, jti) single-use. Required.
	Replay ReplayCache
	Now    func() time.Time
}

// ClientReplayKey is the replay-store key of a client assertion. Its prefix
// keeps it apart from grant keys in a shared store.
func ClientReplayKey(clientID, jti string) string {
	h := sha256.New()
	h.Write([]byte(strconv.Itoa(len(clientID)) + ":" + clientID + ","))
	h.Write([]byte(strconv.Itoa(len(jti)) + ":" + jti + ","))
	return "oauth-wag:client-jti:" + hex.EncodeToString(h.Sum(nil))
}

func clientAuthErr(desc string, cause error) *Error {
	return &Error{Code: CodeInvalidClient, Reason: ReasonClientAuthFailed, Actor: ActorClient, Description: desc, Err: cause}
}

// VerifyClientAssertion authenticates a private_key_jwt client (RFC 7523
// section 3, with the stricter rules of draft-ietf-oauth-rfc7523bis): a
// compact JWS whose iss and sub are the client_id, whose single aud is one
// of opt.Audiences, signed with one of the client's keys, short-lived, with
// a jti accepted once. typ may be absent, "JWT" or client-authentication+jwt;
// any other typ (a grant, an access token) is refused, so no other JWT can
// serve as a client assertion. Every refusal is invalid_client.
func VerifyClientAssertion(ctx context.Context, assertion, clientID string, ck ClientKeys, opt ClientAssertionOptions) error {
	if clientID == "" || ck.Keys == nil || isNilPointer(ck.Keys) || len(ck.Algorithms) == 0 || len(opt.Audiences) != 1 || opt.Replay == nil {
		return &Error{Code: CodeServerError, Reason: ReasonInternal, Description: "client authentication is misconfigured",
			Err: errors.New("VerifyClientAssertion: client, keys, algorithms, replay and exactly one audience (the issuer) are required")}
	}
	if opt.MaxLifetime <= 0 {
		opt.MaxLifetime = DefaultClientAssertionLifetime
	}
	if opt.MaxLifetime > MaxClientAssertionLifetime {
		opt.MaxLifetime = MaxClientAssertionLifetime
	}
	if opt.ClockSkew <= 0 {
		opt.ClockSkew = DefaultClockSkew
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	h, c, err := decode(assertion)
	if err != nil {
		return clientAuthErr("client_assertion is malformed", err)
	}
	if !h.typLoose && h.typNorm != TypClientAuthentication {
		return clientAuthErr("client_assertion typ must be absent, JWT or "+TypClientAuthentication, nil)
	}
	if _, ok := supportedAlgorithms[h.alg]; !ok || !h.algOK || !slices.Contains(ck.Algorithms, h.alg) {
		return clientAuthErr("client_assertion algorithm is not allowed for this client", nil)
	}
	if h.crit {
		return clientAuthErr("client_assertion has a crit header, which is not supported", nil)
	}
	str := func(name string) (string, bool) {
		s, present, err := c.str(name)
		return s, present && err == nil && s != ""
	}
	iss, ok1 := str("iss")
	sub, ok2 := str("sub")
	if !ok1 || !ok2 || iss != clientID || sub != clientID {
		return clientAuthErr("client_assertion iss and sub must both be the client_id", nil)
	}
	// draft-ietf-oauth-rfc7523bis section 4: this server's issuer identifier
	// as the sole audience (a string or a one-member array); never the
	// token endpoint, which is what audience injection exploits.
	auds, ok := audValues(c.raw["aud"])
	if !ok || len(auds) != 1 || !slices.Contains(opt.Audiences, auds[0]) {
		return clientAuthErr("client_assertion aud must be this authorization server's issuer identifier, alone", nil)
	}
	jti, ok := str("jti")
	if !ok || len(jti) > maxJTIBytes {
		return clientAuthErr("client_assertion needs a jti of at most 256 bytes", nil)
	}
	rawExp, present := c.raw["exp"]
	if !present {
		return clientAuthErr("client_assertion has no exp", nil)
	}
	exp, ok := jsonNumber(rawExp)
	if !ok {
		return clientAuthErr("client_assertion exp must be a NumericDate", nil)
	}
	now := float64(opt.Now().UnixNano()) / 1e9
	skew := opt.ClockSkew.Seconds()
	if now >= exp+skew {
		return clientAuthErr("client_assertion has expired", nil)
	}
	if exp-now > opt.MaxLifetime.Seconds()+skew {
		return clientAuthErr(fmt.Sprintf("client_assertion exp is more than %s ahead", opt.MaxLifetime), nil)
	}
	for _, name := range []string{"iat", "nbf"} {
		raw, present := c.raw[name]
		if !present {
			continue
		}
		t, ok := jsonNumber(raw)
		switch {
		case !ok:
			return clientAuthErr("client_assertion "+name+" must be a NumericDate", nil)
		case t > now+skew:
			return clientAuthErr("client_assertion "+name+" is in the future", nil)
		case name == "iat" && exp-t > opt.MaxLifetime.Seconds():
			return clientAuthErr(fmt.Sprintf("client_assertion lifetime exceeds %s", opt.MaxLifetime), nil)
		}
	}
	dot := strings.LastIndexByte(assertion, '.')
	sig, _ := base64.RawURLEncoding.Strict().DecodeString(assertion[dot+1:])
	core := &Registration{Name: clientID, Issuer: clientID, Keys: ck.Keys, Algorithms: ck.Algorithms}
	if err := (&Validator{}).verify(ctx, core, []byte(assertion[:dot]), sig, h); err != nil {
		var we *Error
		if errors.As(err, &we) && we.Code == CodeTemporarilyUnavailable {
			return &Error{Code: CodeTemporarilyUnavailable, Reason: ReasonClientAuthUnavailable,
				Description: "the client's keys could not be obtained; retry later", Err: err}
		}
		return clientAuthErr("client_assertion signature could not be verified with the client's keys", err)
	}
	fresh, err := opt.Replay.Claim(ctx, ClientReplayKey(clientID, jti), floatTime(exp).Add(opt.ClockSkew))
	if err != nil {
		return &Error{Code: CodeTemporarilyUnavailable, Reason: ReasonReplayUnavailable,
			Description: "replay protection is unavailable; retry later", Err: err}
	}
	if !fresh {
		return clientAuthErr("client_assertion has already been used (jti replay)", nil)
	}
	return nil
}
