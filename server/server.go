// Package server is the gateway's HTTP surface: the token endpoint that
// accepts Workload Authorization Grants, RFC 8414 and OpenID Connect
// metadata, the JWK Set, and health checks.
package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/cB-Sigma/oauth-wag/go/idjag"

	"github.com/cB-Sigma/wag-gateway/backend"
	"github.com/cB-Sigma/wag-gateway/entrapeople"
	"github.com/cB-Sigma/wag-gateway/extpolicy"
	"github.com/cB-Sigma/wag-gateway/people"
	"github.com/cB-Sigma/wag-gateway/policy"
	"github.com/cB-Sigma/wag-gateway/wag"
)

// Well-known values.
const (
	GrantTypeJWTBearer = wag.GrantTypeJWTBearer
	GrantProfileWAG    = wag.GrantProfileWAG
	maxFormBytes       = 64 << 10
)

// Config wires the server.
type Config struct {
	// Issuer is the gateway's issuer identifier (the aud of accepted WAGs).
	Issuer string
	// TokenPath is the token endpoint path. Default "/token".
	TokenPath string
	Validator *wag.Validator
	Policy    *policy.Engine
	Backends  map[string]backend.Backend
	// DefaultResource per registration name, used when a request has no
	// resource parameter (Claude Tag sends resource only if configured).
	DefaultResource map[string]string
	// JWKS returns the gateway's public JWK Set document.
	JWKS func() []byte
	// RateLimit is token requests per second per registration (0 = off).
	RateLimit float64
	RateBurst int
	// Ready reports readiness (e.g. Redis ping). Optional.
	Ready  func(ctx context.Context) error
	Logger *slog.Logger
	// MaxDownstreamTTL caps tokens whose lifetime a downstream system sets
	// (Entra, opted-in upstreams). Default 2h.
	MaxDownstreamTTL time.Duration
	// BackendTimeout bounds one backend call. Default 20s.
	BackendTimeout time.Duration
	// InsecureHTTPIssuer allows an http:// issuer for local development.
	InsecureHTTPIssuer bool
	// Extra handlers mounted on the mux (e.g. /ssh/sign).
	Extra map[string]http.Handler

	// IDJAG, Clients and People enable ID-JAGs (a client acting for a
	// person); all three or none.
	IDJAG   *idjag.Verifier
	Clients *Clients
	People  *people.Directory
	// IDJAGDefaultResource per identity provider, used when neither the
	// grant nor the request names a resource.
	IDJAGDefaultResource map[string]string
	// ExternalPolicies are external policy decision points, by name, that
	// rules refer to (Rule.ExternalPolicy).
	ExternalPolicies map[string]*extpolicy.Client

	// Entra accepts RFC 8693 token exchanges of the access tokens of people
	// signed in with Microsoft Entra ID (needs Clients and People).
	Entra *entrapeople.Verifier
	// EntraClientRate and EntraClientBurst limit token exchanges per
	// authenticated client before the subject token is verified. Default
	// 50/s and burst 100, each independently; the limit can't be disabled.
	EntraClientRate  float64
	EntraClientBurst int
}

// Server is an http.Handler.
type Server struct {
	cfg          Config
	mux          *http.ServeMux
	limiters     sync.Map     // registration -> *rate.Limiter
	people       keyedLimiter // per Entra person and client
	entraClients keyedLimiter // token exchanges per client, before verification
}

// New validates cfg and returns a Server.
func New(cfg Config) (*Server, error) {
	if err := wag.ValidateIssuerIdentifier(cfg.Issuer); err != nil {
		if !cfg.InsecureHTTPIssuer || !strings.HasPrefix(cfg.Issuer, "http://") {
			return nil, err
		}
	}
	if cfg.Validator == nil || cfg.Policy == nil || len(cfg.Backends) == 0 || cfg.JWKS == nil {
		return nil, errors.New("server: validator, policy, backends and JWKS are required")
	}
	forPeople := cfg.IDJAG != nil || cfg.Entra != nil
	if forPeople != (cfg.Clients != nil) || forPeople != (cfg.People != nil) {
		return nil, errors.New("server: ID-JAG and Entra token exchange need the clients and the people directory, and those need one of them")
	}
	if cfg.TokenPath == "" {
		cfg.TokenPath = "/token"
	}
	if !validPath(cfg.TokenPath) {
		return nil, errors.New("server: token path must start with / and contain only letters, digits, '/', '.', '_' or '-'")
	}
	if p := issuerPath(cfg.Issuer); p != "" && !validPath(p) {
		return nil, errors.New("server: the issuer path may contain only letters, digits, '/', '.', '_' or '-'")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.MaxDownstreamTTL <= 0 {
		cfg.MaxDownstreamTTL = 2 * time.Hour
	}
	if cfg.BackendTimeout <= 0 {
		cfg.BackendTimeout = 20 * time.Second
	}
	// The per-client limit on token exchanges can't be disabled; rate and
	// burst default independently.
	if cfg.EntraClientRate <= 0 {
		cfg.EntraClientRate = 50
	}
	if cfg.EntraClientBurst <= 0 {
		cfg.EntraClientBurst = 100
	}
	if cfg.RateBurst <= 0 {
		cfg.RateBurst = int(cfg.RateLimit*2) + 1
	}
	s := &Server{cfg: cfg, mux: http.NewServeMux()}
	// Endpoints live under the issuer's path so that the URLs advertised in
	// metadata (issuer + path) resolve.
	base := issuerPath(cfg.Issuer)
	s.mux.HandleFunc("POST "+base+cfg.TokenPath, s.token)
	s.mux.HandleFunc(base+cfg.TokenPath, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Allow", http.MethodPost)
		writeError(w, http.StatusMethodNotAllowed, &wag.Error{Code: wag.CodeInvalidRequest, Description: "use POST"})
	})
	// RFC 8414 path insertion and both OIDC discovery forms; for a root
	// issuer these collapse to the plain well-known paths.
	s.mux.HandleFunc("GET /.well-known/oauth-authorization-server"+base, s.asMetadata)
	s.mux.HandleFunc("GET "+base+"/.well-known/openid-configuration", s.oidcMetadata)
	if base != "" {
		s.mux.HandleFunc("GET /.well-known/openid-configuration"+base, s.oidcMetadata)
	}
	// Some MCP clients require authorization_endpoint in metadata; this one
	// only answers that interactive flows are not supported.
	s.mux.HandleFunc(base+"/authorize", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusBadRequest, &wag.Error{Code: "unsupported_response_type",
			Description: "this authorization server only accepts Workload Authorization Grants at its token endpoint"})
	})
	s.mux.HandleFunc("GET "+base+"/jwks.json", s.jwks)
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	s.mux.HandleFunc("GET /readyz", s.ready)
	for p, h := range cfg.Extra {
		s.mux.Handle(p, h)
	}
	return s, nil
}

func validPath(p string) bool {
	if !strings.HasPrefix(p, "/") || strings.Contains(p, "//") {
		return false
	}
	for _, r := range p {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '/' || r == '.' || r == '_' || r == '-'
		if !ok {
			return false
		}
	}
	return true
}

func issuerPath(iss string) string {
	u, err := url.Parse(iss)
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(u.Path, "/")
}

// TokenEndpoint returns the absolute token endpoint URL.
func (s *Server) TokenEndpoint() string {
	return strings.TrimSuffix(s.cfg.Issuer, "/") + s.cfg.TokenPath
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	s.mux.ServeHTTP(w, r)
}

// Metadata returns the RFC 8414 document.
func (s *Server) Metadata() map[string]any {
	base := strings.TrimSuffix(s.cfg.Issuer, "/")
	return s.grantMetadata(map[string]any{
		"authorization_endpoint":   base + "/authorize",
		"jwks_uri":                 base + "/jwks.json",
		"response_types_supported": []string{},
	})
}

// grantMetadata adds issuer, token endpoint, grant types, grant profiles
// and client authentication methods to a metadata document.
func (s *Server) grantMetadata(base map[string]any) map[string]any {
	if s.cfg.Entra != nil {
		base["grant_types_supported"] = []string{GrantTypeJWTBearer, GrantTypeTokenExchange}
	}
	m, err := wag.GrantMetadata(base, s.cfg.Issuer, s.TokenEndpoint(), s.grantProfiles(), s.cfg.Clients.CIMD())
	if err != nil { // the issuer was validated in New
		panic(err)
	}
	return s.authMetadata(m)
}

func (s *Server) asMetadata(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.Metadata(), "public, max-age=300")
}

// oidcMetadata lets OIDC-only consumers (Vault JWT auth, Entra federated
// credentials) discover the gateway's keys. The gateway issues no ID tokens.
func (s *Server) oidcMetadata(w http.ResponseWriter, _ *http.Request) {
	base := strings.TrimSuffix(s.cfg.Issuer, "/")
	writeJSON(w, http.StatusOK, s.grantMetadata(map[string]any{
		"jwks_uri":                              base + "/jwks.json",
		"authorization_endpoint":                base + "/authorize",
		"response_types_supported":              []string{"id_token"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"ES256", "EdDSA"},
	}), "public, max-age=300")
}

func (s *Server) jwks(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/jwk-set+json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = w.Write(s.cfg.JWKS())
}

func (s *Server) ready(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Ready != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := s.cfg.Ready(ctx); err != nil {
			s.cfg.Logger.Warn("not ready", "err", err)
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
	}
	_, _ = w.Write([]byte("ok\n"))
}

type tokenResponse struct {
	AccessToken     string `json:"access_token"`
	TokenType       string `json:"token_type"`
	ExpiresIn       int64  `json:"expires_in"`
	Scope           string `json:"scope,omitempty"`
	IssuedTokenType string `json:"issued_token_type,omitempty"`
	// Extra members from the backend; standard members always win.
	Extra map[string]any `json:"-"`
}

// MarshalJSON writes the standard members plus the backend's extra members.
func (t tokenResponse) MarshalJSON() ([]byte, error) {
	type std tokenResponse
	b, err := json.Marshal(std(t))
	if err != nil || len(t.Extra) == 0 {
		return b, err
	}
	m := map[string]any{}
	for k, v := range t.Extra {
		m[k] = v
	}
	var base map[string]any
	if err := json.Unmarshal(b, &base); err != nil {
		return nil, err
	}
	for k, v := range base {
		m[k] = v
	}
	for _, k := range []string{"access_token", "token_type", "expires_in", "scope", "issued_token_type"} {
		if _, ok := base[k]; !ok {
			delete(m, k)
		}
	}
	return json.Marshal(m)
}

func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	log := s.cfg.Logger.With("remote", r.RemoteAddr)
	form, werr := readForm(w, r)
	if werr != nil {
		s.refuse(w, log, werr, start)
		return
	}
	if form.Get("grant_type") == GrantTypeTokenExchange && s.cfg.Entra != nil {
		s.tokenEntra(w, r, form, log.With("profile", "entra-obo"), start)
		return
	}
	if form.Get("grant_type") != GrantTypeJWTBearer {
		s.refuse(w, log, &wag.Error{Code: wag.CodeUnsupportedGrantType, Reason: wag.ReasonMalformed, Actor: wag.ActorPlatform,
			Description: "only " + GrantTypeJWTBearer + " carrying a Workload Authorization Grant or an ID-JAG is supported"}, start)
		return
	}
	// The grant's typ alone decides which profile handles it.
	if wag.Dispatch(form.Get("assertion")) == "idjag" {
		s.tokenIDJAG(w, r, form, log.With("profile", "idjag"), start)
		return
	}
	assertion := form.Get("assertion")
	if assertion == "" {
		s.refuse(w, log, &wag.Error{Code: wag.CodeInvalidRequest, Reason: wag.ReasonMalformed, Actor: wag.ActorPlatform,
			Description: "the assertion parameter is required"}, start)
		return
	}

	g, err := s.cfg.Validator.Check(r.Context(), assertion)
	if err != nil {
		s.refuse(w, log, wag.AsError(err), start)
		return
	}
	log = log.With("registration", g.Registration, "agent", g.Agent.String(), "jti_sha256", hashJTI(g.JTI))

	if !s.allow(g.Registration) {
		w.Header().Set("Retry-After", "1")
		s.refuse(w, log, &wag.Error{Code: wag.CodeTemporarilyUnavailable, Reason: wag.ReasonInternal,
			Description: "too many token requests for this workload identity provider; retry later"}, start)
		return
	}

	// Empty parameters are treated as omitted (RFC 6749 section 3.1).
	resource := form.Get("resource")
	if resource == "" {
		resource = s.cfg.DefaultResource[g.Registration]
	}
	scope := form.Get("scope")
	scopePresent := scope != ""
	dec, err := s.cfg.Policy.Decide(g, resource, scope, scopePresent)
	if err != nil {
		s.refuse(w, log, wag.AsError(err), start)
		return
	}
	log = log.With("policy", dec.Rule.Name, "resource", dec.Resource, "backend", dec.Rule.Backend)

	log, e := s.external(r.Context(), log, dec, agentSubject(g), "wag", nil)
	if e != nil {
		s.refuse(w, log, e, start)
		return
	}
	if err := s.cfg.Validator.Consume(r.Context(), g); err != nil {
		s.refuse(w, log, wag.AsError(err), start)
		return
	}

	b := s.cfg.Backends[dec.Rule.Backend]
	bctx, cancel := context.WithTimeout(r.Context(), s.cfg.BackendTimeout)
	defer cancel()
	tok, err := b.Issue(bctx, &backend.Request{
		Grant: g, Agent: g.Agent, Registration: g.Registration, Policy: dec.Rule.Name,
		Resource: dec.Resource, Scopes: dec.Scopes, TTL: dec.TTL, Params: dec.Rule.Params,
	})
	if err != nil {
		s.refuse(w, log, backend.ToOAuth(err), start)
		return
	}
	resp, werr := s.response(log, tok, dec.TTL, dec.Scopes)
	if werr != nil {
		s.refuse(w, log, werr, start)
		return
	}
	log.Info("token issued", "scope", resp.Scope, "expires_in", resp.ExpiresIn, "duration", time.Since(start))
	writeJSON(w, http.StatusOK, resp, "no-store")
}

// response checks a backend's token against the policy and builds the
// token response.
func (s *Server) response(log *slog.Logger, tok *backend.Token, ttl time.Duration, scopes []string) (tokenResponse, *wag.Error) {
	limit := ttl + 5*time.Second
	if tok.LifetimeSetDownstream {
		limit = s.cfg.MaxDownstreamTTL
		if tok.ExpiresIn > ttl+5*time.Second {
			log.Warn("downstream token outlives the policy TTL; its lifetime is set by the downstream identity system",
				"expires_in", tok.ExpiresIn.String(), "policy_ttl", ttl.String())
		}
	}
	for _, sc := range tok.Scopes {
		if !slices.Contains(scopes, sc) && !tok.LifetimeSetDownstream {
			log.Warn("backend granted a scope the policy did not", "scope", sc)
		}
	}
	if tok.ExpiresIn <= 0 || tok.AccessToken == "" || tok.ExpiresIn > limit {
		return tokenResponse{}, &wag.Error{Code: wag.CodeServerError, Reason: wag.ReasonInternal, Description: "token issuance failed",
			Err: fmt.Errorf("backend returned an empty token or a lifetime (%s) outside the policy's %s", tok.ExpiresIn, ttl)}
	}
	resp := tokenResponse{
		AccessToken: tok.AccessToken,
		TokenType:   tok.TokenType,
		ExpiresIn:   int64((tok.ExpiresIn + time.Second/2) / time.Second),
		Extra:       tok.Extra,
	}
	// issued_token_type (RFC 8693) only for tokens that are not plain access
	// tokens, such as AWS credentials or a web identity JWT.
	if tok.IssuedTokenType != "" && tok.IssuedTokenType != "urn:ietf:params:oauth:token-type:access_token" {
		resp.IssuedTokenType = tok.IssuedTokenType
	}
	if resp.TokenType == "" {
		resp.TokenType = "Bearer"
	}
	if resp.ExpiresIn < 1 {
		resp.ExpiresIn = 1
	}
	granted := tok.Scopes
	if granted == nil {
		granted = scopes
	}
	resp.Scope = strings.Join(granted, " ")
	return resp, nil
}

func (s *Server) allow(reg string) bool {
	if s.cfg.RateLimit <= 0 {
		return true
	}
	l, _ := s.limiters.LoadOrStore(reg, rate.NewLimiter(rate.Limit(s.cfg.RateLimit), s.cfg.RateBurst))
	return l.(*rate.Limiter).Allow()
}

func (s *Server) refuse(w http.ResponseWriter, log *slog.Logger, e *wag.Error, start time.Time) {
	status := http.StatusBadRequest
	switch e.Code {
	case wag.CodeServerError:
		status = http.StatusInternalServerError
	case wag.CodeInvalidClient:
		status = http.StatusUnauthorized
	case wag.CodeTemporarilyUnavailable:
		status = http.StatusServiceUnavailable
	}
	if e.HTTPStatus >= 400 && e.HTTPStatus <= 599 {
		status = e.HTTPStatus
	}
	if status == http.StatusServiceUnavailable && w.Header().Get("Retry-After") == "" {
		w.Header().Set("Retry-After", "5")
	}
	level := slog.LevelInfo
	if status >= 500 && e.Code != wag.CodeInvalidClient { // a client's own document or rate limit is not our error
		level = slog.LevelError
	}
	log.Log(context.Background(), level, "token refused", "error", e.Code, "reason", string(e.Reason),
		"actor", string(e.Actor), "description", e.Description, "cause", errString(e.Err), "duration", time.Since(start))
	writeError(w, status, e)
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func writeError(w http.ResponseWriter, status int, e *wag.Error) {
	writeJSON(w, status, map[string]string{"error": e.Code, "error_description": e.ErrorDescription()}, "no-store")
}

func writeJSON(w http.ResponseWriter, status int, v any, cacheControl string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", cacheControl)
	if cacheControl == "no-store" {
		w.Header().Set("Pragma", "no-cache")
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// readForm parses an application/x-www-form-urlencoded body, rejecting
// oversized bodies and repeated parameters. Query parameters are ignored.
func readForm(w http.ResponseWriter, r *http.Request) (url.Values, *wag.Error) {
	bad := func(desc string) *wag.Error {
		return &wag.Error{Code: wag.CodeInvalidRequest, Reason: wag.ReasonMalformed, Actor: wag.ActorPlatform, Description: desc}
	}
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/x-www-form-urlencoded" {
		return nil, bad("the request body must be application/x-www-form-urlencoded")
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		return nil, bad("the request body could not be parsed")
	}
	for k, v := range r.PostForm {
		if len(v) > 1 {
			return nil, bad("parameter " + strings.Map(safeRune, k) + " is repeated")
		}
	}
	return r.PostForm, nil
}

func safeRune(r rune) rune {
	if r == '_' || r == '-' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
		return r
	}
	return -1
}

func hashJTI(jti string) string {
	h := sha256.Sum256([]byte(jti))
	return hex.EncodeToString(h[:8])
}
