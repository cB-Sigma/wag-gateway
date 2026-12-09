package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/cB-Sigma/oauth-wag/go/cimd"

	"github.com/cB-Sigma/wag-gateway/wag"
)

// Client authentication methods.
const (
	AuthClientSecretBasic = "client_secret_basic"
	AuthPrivateKeyJWT     = "private_key_jwt"
)

// MinClientSecretLength is the shortest accepted client secret. Secrets are
// compared as SHA-256 digests, which is sound only for high-entropy values.
const MinClientSecretLength = 32

// Client is a registered OAuth client that may present ID-JAGs.
type Client struct {
	ID     string
	Method string // AuthClientSecretBasic or AuthPrivateKeyJWT
	// Secret (client_secret_basic) is kept only as its SHA-256 digest.
	secretHash [32]byte
	// Keys verify private_key_jwt assertions.
	Keys wag.ClientKeys
	// Replay, if set, holds this client's assertion jtis instead of the
	// shared store.
	Replay wag.ReplayCache
}

// NewSecretClient registers a client_secret_basic client.
func NewSecretClient(id, secret string) (*Client, error) {
	if len(secret) < MinClientSecretLength {
		return nil, errors.New("client secrets must be at least 32 characters (generate them with openssl rand -hex 32; hex needs no form-encoding in HTTP Basic)")
	}
	return &Client{ID: id, Method: AuthClientSecretBasic, secretHash: sha256.Sum256([]byte(secret))}, nil
}

// NewKeyClient registers a private_key_jwt client.
func NewKeyClient(id string, k wag.ClientKeys) (*Client, error) {
	if k.Keys == nil || len(k.Algorithms) == 0 {
		return nil, errors.New("private_key_jwt clients need keys and algorithms")
	}
	return &Client{ID: id, Method: AuthPrivateKeyJWT, Keys: k}, nil
}

// Clients authenticates clients at the token endpoint.
type Clients struct {
	byID map[string]*Client
	opt  wag.ClientAssertionOptions
	cimd *CIMD
}

// CIMD accepts clients whose client_id is the URL of a Client ID Metadata
// Document (oauth-wag go/cimd). Only private_key_jwt is accepted: a public
// client cannot present an ID-JAG.
type CIMD struct {
	Settings *cimd.Settings
	Resolver *cimd.Resolver
	Auth     *cimd.Authenticator
	// Trusted are identifiers a client_id may not equal, even loosely
	// (case of scheme and host, a trailing slash): this server's issuer and
	// token endpoint, resources and issuers. Compare with NormURL.
	Trusted map[string]bool
	// Denied client_ids are refused (revocation of one document client),
	// keyed by NormURL.
	Denied map[string]bool
}

// NormURL compares URL-like identifiers loosely: scheme and host in lower
// case, without a trailing slash.
func NormURL(s string) string {
	s = strings.TrimSuffix(s, "/")
	if i := strings.Index(s, "://"); i > 0 {
		host, path, _ := strings.Cut(s[i+3:], "/")
		s = strings.ToLower(s[:i]) + "://" + strings.ToLower(host)
		if path != "" {
			s += "/" + path
		}
	}
	return s
}

// IsClient reports whether id is to be treated as a document client.
func (x *CIMD) IsClient(id string) bool {
	if x == nil || len(id) > 255 || x.Denied[NormURL(id)] || x.Trusted[NormURL(id)] {
		return false
	}
	// One spelling per client: no default, empty or zero-padded port, empty
	// query, percent-encoding or empty path segment, so that the trusted and denied checks above cannot
	// be sidestepped with an equivalent URL.
	u, err := url.Parse(id)
	if err != nil || strings.HasSuffix(u.Host, ":") || strings.HasPrefix(u.Port(), "0") ||
		(u.Scheme == "https" && u.Port() == "443") || (u.Scheme == "http" && u.Port() == "80") ||
		u.ForceQuery || strings.Contains(id, "%") || strings.Contains(u.Path, "//") {
		return false
	}
	return cimd.CheckClientID(id, x.Settings) == nil
}

// SetCIMD enables metadata-document clients. Registered clients keep
// precedence: a registered id is never resolved as a document.
func (c *Clients) SetCIMD(x *CIMD) { c.cimd = x }

// CIMD reports whether metadata-document clients are accepted.
func (c *Clients) CIMD() bool { return c != nil && c.cimd != nil }

// Known reports whether id is a registered client, or a client_id URL that
// metadata-document clients may use.
func (c *Clients) Known(id string) bool {
	return c.Has(id) || (c.CIMD() && c.cimd.IsClient(id))
}

// NewClients builds a client store. opt configures private_key_jwt.
func NewClients(list []*Client, opt wag.ClientAssertionOptions) (*Clients, error) {
	c := &Clients{byID: map[string]*Client{}, opt: opt}
	for _, cl := range list {
		if cl.ID == "" || c.byID[cl.ID] != nil {
			return nil, errors.New("client ids must be unique and non-empty")
		}
		if strings.ContainsAny(cl.ID, ":") && cl.Method == AuthClientSecretBasic {
			// RFC 6749 2.3.1 form-encodes the id, so ":" is possible, but
			// ids with colons are easy to mis-encode; keep them out.
			return nil, errors.New("client_secret_basic client ids must not contain ':'")
		}
		c.byID[cl.ID] = cl
	}
	return c, nil
}

// Methods returns the authentication methods in use, for metadata.
func (c *Clients) Methods() []string {
	var basic bool
	pk := c.cimd != nil
	for _, cl := range c.byID {
		basic = basic || cl.Method == AuthClientSecretBasic
		pk = pk || cl.Method == AuthPrivateKeyJWT
	}
	var out []string
	if basic {
		out = append(out, AuthClientSecretBasic)
	}
	if pk {
		out = append(out, AuthPrivateKeyJWT)
	}
	return out
}

// Algorithms returns the private_key_jwt signing algorithms in use.
func (c *Clients) Algorithms() []string {
	seen := map[string]bool{}
	var out []string
	lists := [][]string{}
	for _, cl := range c.byID {
		lists = append(lists, cl.Keys.Algorithms)
	}
	if c.cimd != nil {
		lists = append(lists, CIMDAlgorithms)
	}
	for _, l := range lists {
		for _, a := range l {
			if !seen[a] {
				seen[a] = true
				out = append(out, a)
			}
		}
	}
	return out
}

// Has reports whether id is a registered client.
func (c *Clients) Has(id string) bool { return c != nil && c.byID[id] != nil }

// AuthResult is the outcome of client authentication.
type AuthResult struct {
	clientID *string // nil: the request carried no client authentication
	basic    bool    // HTTP Basic was used (for the 401 challenge)
}

// ClientID returns the authenticated client, or nil without client
// authentication.
func (a AuthResult) ClientID() *string { return a.clientID }

var dummyHash = sha256.Sum256([]byte("wag-gateway: no such client"))

// Authenticate applies RFC 6749 section 2.3: at most one method per
// request; client_secret_basic (Authorization: Basic) or private_key_jwt
// (client_assertion). client_secret_post is not supported. A client_id form
// parameter, if also sent, must name the same client. A request with no
// client authentication returns a nil clientID and no error.
func (c *Clients) Authenticate(ctx context.Context, r *http.Request, form url.Values) (AuthResult, *wag.Error) {
	return c.AuthenticateWith(ctx, r, form, nil)
}

// AuthenticateWith is Authenticate with a precheck for metadata-document
// clients: it runs with the claimed client_id before the document is
// fetched, and its refusal is returned as is. Without one, document clients
// are refused.
func (c *Clients) AuthenticateWith(ctx context.Context, r *http.Request, form url.Values,
	precheck func(ctx context.Context, clientID string) *wag.Error) (AuthResult, *wag.Error) {
	var res AuthResult
	fail := func(desc string, err error) (AuthResult, *wag.Error) {
		return res, &wag.Error{Code: wag.CodeInvalidClient, Reason: wag.ReasonClientAuthFailed, Actor: wag.ActorClient,
			Description: desc, Err: err}
	}
	for _, p := range []string{"client_id", "client_secret", "client_assertion", "client_assertion_type"} {
		if len(form[p]) > 1 {
			return res, &wag.Error{Code: wag.CodeInvalidRequest, Reason: wag.ReasonMalformed, Actor: wag.ActorClient,
				Description: p + " is repeated"}
		}
	}
	formID := form.Get("client_id")
	authz := r.Header.Get("Authorization")
	scheme, cred, _ := strings.Cut(authz, " ")
	basic := authz != "" && strings.EqualFold(scheme, "Basic")
	_, hasAssertion := form["client_assertion"]
	_, hasAssertionType := form["client_assertion_type"]
	jwt := hasAssertion || hasAssertionType
	switch {
	case authz != "" && !basic:
		return fail("only HTTP Basic client authentication is accepted in the Authorization header", nil)
	case form.Has("client_secret"):
		return fail("client_secret_post is not supported; use client_secret_basic or private_key_jwt", nil)
	case basic && jwt:
		return res, &wag.Error{Code: wag.CodeInvalidRequest, Reason: wag.ReasonMalformed, Actor: wag.ActorClient,
			Description: "use exactly one client authentication method"}
	}
	res.basic = basic
	var id string
	switch {
	case basic:
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(cred))
		if err != nil {
			return fail("malformed HTTP Basic credentials", err)
		}
		u, p, ok := strings.Cut(string(raw), ":")
		if !ok {
			return fail("malformed HTTP Basic credentials", nil)
		}
		// RFC 6749 2.3.1: both parts are application/x-www-form-urlencoded.
		uid, err1 := url.QueryUnescape(u)
		secret, err2 := url.QueryUnescape(p)
		if err1 != nil || err2 != nil || uid == "" {
			return fail("malformed HTTP Basic credentials", errors.Join(err1, err2))
		}
		cl := c.byID[uid]
		want := dummyHash
		if cl != nil && cl.Method == AuthClientSecretBasic {
			want = cl.secretHash
		}
		got := sha256.Sum256([]byte(secret))
		if subtle.ConstantTimeCompare(got[:], want[:]) != 1 || cl == nil || cl.Method != AuthClientSecretBasic {
			return fail("client authentication failed", nil)
		}
		// The configured spelling, not the header's: the id that is
		// logged and bound to tokens comes from the gateway's own config.
		id = cl.ID
	case jwt:
		if form.Get("client_assertion_type") != wag.ClientAssertionType || form.Get("client_assertion") == "" {
			return fail("client_assertion_type must be "+wag.ClientAssertionType+" with a client_assertion", nil)
		}
		// The client is named by the assertion's iss; client_id is optional.
		uid := formID
		if uid == "" {
			uid = unverifiedIssuer(form.Get("client_assertion"))
		}
		cl := c.byID[uid]
		if cl == nil && c.cimd.IsClient(uid) {
			return c.authenticateCIMD(ctx, form, uid, precheck)
		}
		if cl == nil || cl.Method != AuthPrivateKeyJWT {
			return fail("client authentication failed", nil)
		}
		opt := c.opt
		if cl.Replay != nil {
			opt.Replay = cl.Replay
		}
		if err := wag.VerifyClientAssertion(ctx, form.Get("client_assertion"), uid, cl.Keys, opt); err != nil {
			we := wag.AsError(err)
			if we.Code != wag.CodeInvalidClient {
				return res, we
			}
			return fail("client authentication failed", err)
		}
		id = cl.ID
	default:
		return res, nil
	}
	if formID != "" && formID != id {
		return fail("client_id does not match the authenticated client", nil)
	}
	res.clientID = &id
	return res, nil
}

// unverifiedIssuer reads iss from a JWT without verifying it, only to look
// up the client whose keys then verify the whole assertion (which must
// carry the same iss).
func unverifiedIssuer(jwt string) string { return unverifiedClaim(jwt, "iss") }

// unverifiedClaim reads a string claim without verifying the JWT (for
// lookups and size checks only).
func unverifiedClaim(jwt, name string) string {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 || len(jwt) > wag.MaxAssertionBytes {
		return ""
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var c map[string]any
	if json.Unmarshal(b, &c) != nil {
		return ""
	}
	v, _ := c[name].(string)
	return v
}

// CIMDAlgorithms are the client assertion algorithms go/cimd accepts.
var CIMDAlgorithms = []string{"ES256", "ES384", "EdDSA", "RS256", "PS256"}

// authenticateCIMD resolves the client's metadata document and verifies its
// private_key_jwt assertion with the document's keys.
func (c *Clients) authenticateCIMD(ctx context.Context, form url.Values, uid string,
	precheck func(ctx context.Context, clientID string) *wag.Error) (AuthResult, *wag.Error) {
	var res AuthResult
	// A cheap sanity check (not authentication: the claims are unverified):
	// the assertion must claim to be this client, with a bounded jti.
	ca := form.Get("client_assertion")
	if unverifiedClaim(ca, "iss") != uid || unverifiedClaim(ca, "sub") != uid ||
		len(unverifiedClaim(ca, "jti")) > wag.MaxClientAssertionJTI {
		return res, &wag.Error{Code: wag.CodeInvalidClient, Reason: wag.ReasonClientAuthFailed, Actor: wag.ActorClient,
			Description: "client authentication failed"}
	}
	if precheck == nil {
		return res, &wag.Error{Code: wag.CodeInvalidClient, Reason: wag.ReasonClientAuthFailed, Actor: wag.ActorClient,
			Description: "client authentication failed"}
	}
	if e := precheck(ctx, uid); e != nil {
		return res, e
	}
	md, err := c.cimd.Resolver.Resolve(ctx, uid)
	if err != nil {
		return res, wag.AsError(wag.FromIDJAG(err))
	}
	// The Authorization header was refused above when a client_assertion is
	// present, so it is absent here.
	cl, err := c.cimd.Auth.Authenticate(ctx, form, false, md)
	if err != nil {
		return res, wag.AsError(wag.FromIDJAG(err))
	}
	if !cl.Authenticated || cl.ClientID != uid {
		return res, &wag.Error{Code: wag.CodeInvalidClient, Reason: wag.ReasonClientAuthFailed, Actor: wag.ActorClient,
			Description: "client authentication failed"}
	}
	id := cl.ClientID
	res.clientID = &id
	return res, nil
}
