// Package jwt is the default backend: it issues RFC 9068 JWT access tokens
// signed with the gateway's own key, audience-restricted to the requested
// resource. Resource servers verify them with the gateway's JWK Set.
package jwt

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/cB-Sigma/wag-gateway/backend"
	"github.com/cB-Sigma/wag-gateway/signing"
)

// Subject modes.
const (
	// SubjectPrefixed sets sub to "<registration>:<sub>", unique across
	// registrations even when issuers use short agent ids.
	SubjectPrefixed = "prefixed"
	// SubjectOriginal keeps the WAG's sub. Use only when every trusted
	// issuer's subjects are globally unique (e.g. wimse:// URIs).
	SubjectOriginal = "original"
)

// TypAccessToken is the RFC 9068 JOSE typ.
const TypAccessToken = "at+jwt"

// Options configures the backend.
type Options struct {
	Name    string
	Issuer  string // the gateway's issuer identifier
	Keys    *signing.Keyset
	Subject string // SubjectPrefixed (default) or SubjectOriginal
	Now     func() time.Time
}

// Backend issues signed access tokens.
type Backend struct{ opt Options }

// New returns a JWT backend.
func New(opt Options) (*Backend, error) {
	if opt.Name == "" || opt.Issuer == "" || opt.Keys == nil {
		return nil, errors.New("jwt backend: name, issuer and keys are required")
	}
	switch opt.Subject {
	case "":
		opt.Subject = SubjectPrefixed
	case SubjectPrefixed, SubjectOriginal:
	default:
		return nil, errors.New("jwt backend: subject must be prefixed or original")
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	return &Backend{opt: opt}, nil
}

// Name implements backend.Backend.
func (b *Backend) Name() string { return b.opt.Name }

// WAGClaims is the "wag" object carried in issued tokens so resource servers
// can apply their own policy without seeing the grant. nickname is never
// included.
type WAGClaims struct {
	Issuer       string `json:"iss"`
	Subject      string `json:"sub"`
	Tenant       string `json:"tenant,omitempty"`
	Workspace    string `json:"workspace,omitempty"`
	AgentID      string `json:"agent_id,omitempty"`
	Platform     string `json:"platform,omitempty"`
	AudTenant    string `json:"aud_tenant,omitempty"`
	Registration string `json:"registration"`
	Policy       string `json:"policy"`
}

// Claims is the access token claim set.
type Claims struct {
	Issuer    string    `json:"iss"`
	Subject   string    `json:"sub"`
	Audience  string    `json:"aud"`
	ExpiresAt int64     `json:"exp"`
	IssuedAt  int64     `json:"iat"`
	NotBefore int64     `json:"nbf"`
	JTI       string    `json:"jti"`
	ClientID  string    `json:"client_id"`
	Scope     string    `json:"scope,omitempty"`
	WAG       WAGClaims `json:"wag"`
}

// Issue implements backend.Backend.
func (b *Backend) Issue(_ context.Context, req *backend.Request) (*backend.Token, error) {
	if req.TTL <= 0 {
		return nil, errors.New("jwt backend: non-positive TTL")
	}
	now := b.opt.Now()
	sub := req.Agent.Subject
	if b.opt.Subject == SubjectPrefixed {
		sub = req.Registration + ":" + req.Agent.Subject
	}
	g := req.Grant
	c := Claims{
		Issuer:    b.opt.Issuer,
		Subject:   sub,
		Audience:  req.Resource,
		IssuedAt:  now.Unix(),
		NotBefore: now.Unix(),
		ExpiresAt: now.Add(req.TTL).Unix(),
		JTI:       randomID(),
		ClientID:  "wag:" + req.Registration,
		Scope:     strings.Join(req.Scopes, " "),
		WAG: WAGClaims{
			Issuer: req.Agent.Issuer, Subject: req.Agent.Subject, Tenant: req.Agent.Tenant,
			Workspace: g.Workspace, AgentID: g.AgentID, Platform: g.Platform, AudTenant: g.AudTenant,
			Registration: req.Registration, Policy: req.Policy,
		},
	}
	tok, err := b.opt.Keys.Sign(TypAccessToken, c)
	if err != nil {
		return nil, err
	}
	return &backend.Token{
		AccessToken:     tok,
		TokenType:       "Bearer",
		ExpiresIn:       req.TTL,
		Scopes:          req.Scopes,
		IssuedTokenType: "urn:ietf:params:oauth:token-type:access_token",
	}, nil
}

func randomID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
