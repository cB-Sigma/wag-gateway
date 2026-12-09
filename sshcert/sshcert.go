// Package sshcert serves POST /ssh/sign: it turns a wag-gateway access token
// plus an SSH public key into a short-lived SSH user certificate from a
// signing backend (Vault/OpenBao SSH secrets engine).
//
// Request:
//
//	POST /ssh/sign
//	Authorization: Bearer <access token issued by this gateway's jwt backend>
//	Content-Type: application/json
//
//	{"public_key": "ssh-ed25519 AAAA...", "principals": ["deploy"]}
//
// principals is optional; it must be a subset of the policy's
// params.ssh_principals and defaults to all of them.
//
// Response:
//
//	{"certificate": "ssh-ed25519-cert-v01@openssh.com AAAA...",
//	 "principals": ["deploy"], "valid_before": "2026-12-09T10:05:00Z",
//	 "key_id": "wag:acme:wimse://...", "serial": "..."}
//
// The access token must have been issued under a policy whose params set
// ssh_backend (the name of a backend in ssh mode) and ssh_principals. The
// policy is re-checked against the agent recorded in the token, so removing
// an agent from the policy stops new certificates at once.
package sshcert

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	jwtbackend "github.com/cB-Sigma/wag-gateway/backend/jwt"
	"github.com/cB-Sigma/wag-gateway/policy"
	"github.com/cB-Sigma/wag-gateway/protectedresource"
	"github.com/cB-Sigma/wag-gateway/wag"
)

// SignRequest is what a Signer receives.
type SignRequest struct {
	PublicKey  string
	Principals []string
	TTL        time.Duration
	KeyID      string
}

// Certificate is a signed SSH certificate.
type Certificate struct {
	Certificate string
	Serial      string
}

// Signer signs SSH user certificates.
type Signer interface {
	Sign(ctx context.Context, req *SignRequest) (*Certificate, error)
	MaxTTL() time.Duration
}

// Handler serves POST /ssh/sign.
type Handler struct {
	Verifier *protectedresource.Verifier
	Policy   func() *policy.Engine
	Signers  map[string]Signer
	Log      func(msg string, args ...any)
	Now      func() time.Time
}

// DefaultTTL is used when a policy sets no ssh_ttl.
const DefaultTTL = 5 * time.Minute

type response struct {
	Certificate string   `json:"certificate"`
	Principals  []string `json:"principals"`
	ValidBefore string   `json:"valid_before"`
	KeyID       string   `json:"key_id"`
	Serial      string   `json:"serial,omitempty"`
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeErr(w, http.StatusMethodNotAllowed, "invalid_request", "use POST")
		return
	}
	scheme, tok, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || tok == "" {
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeErr(w, http.StatusUnauthorized, "invalid_token", "a bearer access token from this gateway is required")
		return
	}
	claims, err := h.Verifier.Verify(r.Context(), strings.TrimSpace(tok))
	if err != nil {
		h.log("ssh sign refused", "reason", "token", "err", err)
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		writeErr(w, http.StatusUnauthorized, "invalid_token", "the access token is not valid")
		return
	}
	var body struct {
		PublicKey  string   `json:"public_key"`
		Principals []string `json:"principals"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_request", "body must be JSON with public_key and optional principals")
		return
	}
	pub, err := parsePublicKey(body.PublicKey)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	rule, signer, allowed, ttl, werr := h.authorize(claims)
	if werr != "" {
		h.log("ssh sign refused", "reason", werr, "registration", claims.WAG.Registration, "sub", claims.WAG.Subject, "policy", claims.WAG.Policy)
		writeErr(w, http.StatusForbidden, "access_denied", werr)
		return
	}
	principals := allowed
	if len(body.Principals) > 0 {
		for _, p := range body.Principals {
			if !contains(allowed, p) {
				writeErr(w, http.StatusForbidden, "access_denied", "a requested principal is not allowed for this agent")
				return
			}
		}
		principals = dedupe(body.Principals)
	}
	if ttl > signer.MaxTTL() {
		ttl = signer.MaxTTL()
	}
	keyID := "wag:" + claims.WAG.Registration + ":" + claims.WAG.Subject
	cert, err := signer.Sign(r.Context(), &SignRequest{
		PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))), Principals: principals, TTL: ttl, KeyID: keyID,
	})
	if err != nil {
		h.log("ssh sign failed", "err", err, "policy", rule.Name)
		writeErr(w, http.StatusBadGateway, "server_error", "the certificate authority could not sign the key")
		return
	}
	now := time.Now
	if h.Now != nil {
		now = h.Now
	}
	h.log("ssh certificate issued", "registration", claims.WAG.Registration, "sub", claims.WAG.Subject, "policy", rule.Name,
		"principals", strings.Join(principals, ","), "ttl", ttl.String(), "serial", cert.Serial)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(response{
		Certificate: cert.Certificate, Principals: principals, KeyID: keyID, Serial: cert.Serial,
		ValidBefore: now().Add(ttl).UTC().Format(time.RFC3339),
	})
}

// authorize re-checks the policy recorded in the token.
func (h *Handler) authorize(c *jwtbackend.Claims) (*policy.Rule, Signer, []string, time.Duration, string) {
	eng := h.Policy()
	if eng == nil {
		return nil, nil, nil, 0, "policy unavailable"
	}
	rule, ok := eng.Rule(c.WAG.Policy)
	if !ok || rule.Registration != c.WAG.Registration {
		return nil, nil, nil, 0, "the policy that issued this token no longer exists"
	}
	if !containsStr(rule.Resources, c.Audience) {
		return nil, nil, nil, 0, "the token's audience is not a resource of its policy"
	}
	g := &wag.Grant{
		Registration: c.WAG.Registration, Subject: c.WAG.Subject, Workspace: c.WAG.Workspace,
		AgentID: c.WAG.AgentID, AudTenant: c.WAG.AudTenant, Tenant: c.WAG.Tenant, Platform: c.WAG.Platform,
		Claims: map[string]json.RawMessage{},
	}
	for k, v := range map[string]string{"tenant": c.WAG.Tenant, "workspace": c.WAG.Workspace, "agent_id": c.WAG.AgentID, "platform": c.WAG.Platform} {
		if v != "" {
			b, _ := json.Marshal(v)
			g.Claims[k] = b
		}
	}
	if !rule.Matches(g) {
		return nil, nil, nil, 0, "the agent no longer matches its policy"
	}
	name := rule.Params["ssh_backend"]
	signer, ok := h.Signers[name]
	if name == "" || !ok {
		return nil, nil, nil, 0, "the agent's policy does not allow SSH certificates"
	}
	var principals []string
	for _, p := range strings.Split(rule.Params["ssh_principals"], ",") {
		if p = strings.TrimSpace(p); p != "" {
			principals = append(principals, p)
		}
	}
	if len(principals) == 0 {
		return nil, nil, nil, 0, "the agent's policy lists no SSH principals"
	}
	ttl := DefaultTTL
	if s := rule.Params["ssh_ttl"]; s != "" {
		d, err := time.ParseDuration(s)
		if err != nil || d <= 0 {
			return nil, nil, nil, 0, "the agent's policy has an invalid ssh_ttl"
		}
		ttl = d
	}
	return rule, signer, principals, ttl, ""
}

// parsePublicKey accepts one authorized_keys line of an Ed25519, ECDSA or
// RSA (>= 2048 bit) public key. Certificates and security-key types are
// accepted only as plain keys (sk-*) — certificates are refused.
func parsePublicKey(s string) (ssh.PublicKey, error) {
	if len(s) == 0 || len(s) > 8<<10 {
		return nil, errors.New("public_key is required")
	}
	pub, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(s))
	if err != nil || len(strings.TrimSpace(string(rest))) > 0 {
		return nil, errors.New("public_key must be one OpenSSH public key")
	}
	switch pub.Type() {
	case ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256:
	case ssh.KeyAlgoRSA:
		if ck, ok := pub.(ssh.CryptoPublicKey); ok {
			if rk, ok := ck.CryptoPublicKey().(interface{ Size() int }); ok && rk.Size()*8 < 2048 {
				return nil, errors.New("RSA public keys must be at least 2048 bits")
			}
		}
	default:
		return nil, errors.New("unsupported public key type " + pub.Type())
	}
	return pub, nil
}

func (h *Handler) log(msg string, args ...any) {
	if h.Log != nil {
		h.Log(msg, args...)
	}
}

func writeErr(w http.ResponseWriter, status int, code, desc string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code, "error_description": desc})
}

func contains(list []string, s string) bool { return containsStr(list, s) }

func containsStr(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func dedupe(in []string) []string {
	var out []string
	for _, s := range in {
		if !containsStr(out, s) {
			out = append(out, s)
		}
	}
	return out
}
