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
// The access token must have been issued for the policy's dedicated SSH
// resource (params.ssh_resource, which must also be listed in the policy's
// resources) under a policy whose params set ssh_backend (a backend in ssh
// mode) and ssh_principals. A token for any other resource is refused, so a
// resource server that receives an agent's token cannot mint certificates
// with it. The policy is re-checked against the agent recorded in the token,
// so removing an agent from the policy stops new certificates at once.
// Certificates never outlive the access token.
//
// A person's token (an ID-JAG, see people) works the same way under a
// policy for people, except that the principals are the person's own
// (users[].ssh_principals, default the user name) rather than
// params.ssh_principals, and the key id records the client acting for them:
// "idjag:<identity provider>:<user>:client:<client_id>". At every request
// the policy, the user's link to the token's subject and the client's
// registration are re-checked.
package sshcert

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	jwtbackend "github.com/cB-Sigma/wag-gateway/backend/jwt"
	"github.com/cB-Sigma/wag-gateway/people"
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
	parsed      *ssh.Certificate
}

// checkCert parses what the CA returned and checks it is a user
// certificate for the submitted key, with exactly the requested principals
// and no longer than allowed.
func checkCert(c *Certificate, pub ssh.PublicKey, principals []string, notAfter time.Time) error {
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(c.Certificate))
	if err != nil {
		return fmt.Errorf("parse certificate: %w", err)
	}
	cert, ok := k.(*ssh.Certificate)
	if !ok {
		return errors.New("the CA did not return a certificate")
	}
	switch {
	case cert.CertType != ssh.UserCert:
		return errors.New("not a user certificate")
	case !bytes.Equal(cert.Key.Marshal(), pub.Marshal()):
		return errors.New("certificate is for a different key")
	case !sameSet(cert.ValidPrincipals, principals):
		return fmt.Errorf("certificate principals %v differ from the requested %v", cert.ValidPrincipals, principals)
	case cert.ValidBefore == ssh.CertTimeInfinity || time.Unix(int64(min(cert.ValidBefore, uint64(1<<62))), 0).After(notAfter):
		return errors.New("certificate outlives the allowed lifetime")
	}
	c.parsed = cert
	return nil
}

func sameSet(a, b []string) bool {
	x, y := slices.Clone(a), slices.Clone(b)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(slices.Compact(x), slices.Compact(y))
}

// CheckPolicy validates SSH params of a rule at startup.
func CheckPolicy(r *policy.Rule, signers map[string]Signer) error {
	name := r.Params["ssh_backend"]
	if name == "" {
		for _, k := range []string{"ssh_resource", "ssh_principals", "ssh_ttl"} {
			if r.Params[k] != "" {
				return fmt.Errorf("policy %q: params.%s needs params.ssh_backend", r.Name, k)
			}
		}
		return nil
	}
	if _, ok := signers[name]; !ok {
		return fmt.Errorf("policy %q: ssh_backend %q is not a backend in ssh mode", r.Name, name)
	}
	res := r.Params["ssh_resource"]
	if res == "" || !containsStr(r.Resources, res) {
		return fmt.Errorf("policy %q: params.ssh_resource must name one of the policy's resources, dedicated to SSH", r.Name)
	}
	switch {
	case r.IsPerson() && r.Params["ssh_principals"] != "":
		return fmt.Errorf("policy %q: a policy for people takes SSH principals from users[].ssh_principals, not params.ssh_principals", r.Name)
	case !r.IsPerson() && strings.TrimSpace(r.Params["ssh_principals"]) == "":
		return fmt.Errorf("policy %q: params.ssh_principals is required", r.Name)
	}
	if s := r.Params["ssh_ttl"]; s != "" {
		if d, err := time.ParseDuration(s); err != nil || d < time.Second {
			return fmt.Errorf("policy %q: ssh_ttl must be a duration of at least 1s", r.Name)
		}
	}
	return nil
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
	// People looks up local users for tokens issued to people; nil when no
	// identity providers are configured (such tokens are then refused).
	People func() *people.Directory
	// ClientKnown reports whether a client is still configured (tokens
	// issued to a removed client get no certificates).
	ClientKnown func(string) bool
	// IdentityProviderAllows reports whether the identity provider is still
	// configured with this issuer and tenant and still accepts this client.
	IdentityProviderAllows func(idp, issuer, tenant, client string) bool
	Log                    func(msg string, args ...any)
	Now                    func() time.Time
	// External asks the rule's external policy, if any, about this exact
	// certificate. It returns "" to allow; otherwise a refusal, and whether
	// the policy decision point could not be reached.
	External func(ctx context.Context, rule *policy.Rule, c *jwtbackend.Claims, principals []string, ttl time.Duration) (refusal string, unavailable bool)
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
	err = dec.Decode(&body)
	if err == nil && dec.More() {
		err = errors.New("trailing data")
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_request", "body must be JSON with public_key and optional principals")
		return
	}
	pub, err := parsePublicKey(body.PublicKey)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	var (
		rule    *policy.Rule
		signer  Signer
		allowed []string
		ttl     time.Duration
		werr    string
		who     []any
		keyID   string
	)
	switch {
	case claims.WAG != nil:
		rule, signer, allowed, ttl, werr = h.authorize(claims)
		who = []any{"registration", claims.WAG.Registration, "sub", claims.WAG.Subject, "policy", claims.WAG.Policy}
		keyID = "wag:" + claims.WAG.Registration + ":" + claims.WAG.Subject
	case claims.Person != nil:
		p := claims.Person
		rule, signer, allowed, ttl, werr = h.authorizePerson(claims)
		who = []any{"identity_provider", p.IdentityProvider, "user", p.User, "client", p.ClientID, "policy", p.Policy,
			"audit", "person " + p.User + " via client " + p.ClientID}
		keyID = "idjag:" + p.IdentityProvider + ":" + p.User + ":client:" + p.ClientID
	default:
		werr = "the access token names neither an agent nor a person"
	}
	if werr != "" {
		h.log("ssh sign refused", append([]any{"reason", werr}, who...)...)
		writeErr(w, http.StatusForbidden, "access_denied", werr)
		return
	}
	principals := dedupe(allowed)
	if len(body.Principals) > 0 {
		for _, p := range body.Principals {
			if !contains(allowed, p) {
				writeErr(w, http.StatusForbidden, "access_denied", "a requested principal is not allowed")
				return
			}
		}
		principals = dedupe(body.Principals)
	}
	now := time.Now
	if h.Now != nil {
		now = h.Now
	}
	if ttl > signer.MaxTTL() {
		ttl = signer.MaxTTL()
	}
	// A certificate never outlives the access token that obtained it.
	if left := time.Unix(claims.ExpiresAt, 0).Sub(now()); ttl > left {
		ttl = left
	}
	if ttl < time.Second {
		writeErr(w, http.StatusUnauthorized, "invalid_token", "the access token is about to expire")
		return
	}
	if rule.ExternalPolicy != "" && h.External == nil {
		// Never sign without the external policy the rule names.
		h.log("ssh sign refused", append([]any{"reason", "external policy check not configured"}, who...)...)
		writeErr(w, http.StatusInternalServerError, "server_error", "the external policy cannot be checked")
		return
	}
	if h.External != nil {
		if refusal, unavailable := h.External(r.Context(), rule, claims, principals, ttl); refusal != "" {
			h.log("ssh sign refused", append([]any{"reason", refusal}, who...)...)
			if unavailable {
				w.Header().Set("Retry-After", "1")
				writeErr(w, http.StatusServiceUnavailable, "temporarily_unavailable", "the external policy could not be reached; retry later")
				return
			}
			writeErr(w, http.StatusForbidden, "access_denied", "the external policy does not allow this certificate")
			return
		}
	}
	cert, err := signer.Sign(r.Context(), &SignRequest{
		PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))), Principals: principals, TTL: ttl, KeyID: keyID,
	})
	if err == nil {
		err = checkCert(cert, pub, principals, now().Add(ttl+time.Minute))
	}
	if err != nil {
		h.log("ssh sign failed", "err", err, "policy", rule.Name)
		writeErr(w, http.StatusBadGateway, "server_error", "the certificate authority could not sign the key")
		return
	}
	h.log("ssh certificate issued", append(who, "rule", rule.Name,
		"principals", strings.Join(principals, ","), "ttl", ttl.String(), "serial", cert.Serial, "key_id", keyID)...)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(response{
		Certificate: cert.Certificate, Principals: cert.parsed.ValidPrincipals, KeyID: cert.parsed.KeyId, Serial: cert.Serial,
		ValidBefore: time.Unix(int64(min(cert.parsed.ValidBefore, uint64(1<<62))), 0).UTC().Format(time.RFC3339),
	})
}

// authorize re-checks the policy recorded in the token.
func (h *Handler) authorize(c *jwtbackend.Claims) (*policy.Rule, Signer, []string, time.Duration, string) {
	eng := h.Policy()
	if eng == nil {
		return nil, nil, nil, 0, "policy unavailable"
	}
	rule, ok := eng.Rule(c.WAG.Policy)
	if !ok || rule.IsPerson() || rule.Registration != c.WAG.Registration {
		return nil, nil, nil, 0, "the policy that issued this token no longer exists"
	}
	sshResource := rule.Params["ssh_resource"]
	if sshResource == "" || c.Audience != sshResource || !containsStr(rule.Resources, sshResource) {
		return nil, nil, nil, 0, "the access token was not issued for this policy's SSH resource"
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

// authorizePerson re-checks a person's token: the policy for people it
// records, the SSH resource, the user's link (still present) and the
// policy's users and clients. The principals are the user's.
func (h *Handler) authorizePerson(c *jwtbackend.Claims) (*policy.Rule, Signer, []string, time.Duration, string) {
	p := c.Person
	eng := h.Policy()
	if eng == nil || h.People == nil || h.People() == nil {
		return nil, nil, nil, 0, "SSH certificates for people are not configured"
	}
	rule, ok := eng.Rule(p.Policy)
	if !ok || !rule.IsPerson() || rule.IdentityProvider != p.IdentityProvider {
		return nil, nil, nil, 0, "the policy that issued this token no longer exists"
	}
	sshResource := rule.Params["ssh_resource"]
	if sshResource == "" || c.Audience != sshResource || !containsStr(rule.Resources, sshResource) {
		return nil, nil, nil, 0, "the access token was not issued for this policy's SSH resource"
	}
	user, ok := h.People().User(p.User)
	if !ok || !h.People().Linked(p.IdentityProvider, p.Subject, p.EmailLink, p.User) || h.ClientKnown == nil || !h.ClientKnown(p.ClientID) ||
		h.IdentityProviderAllows == nil || !h.IdentityProviderAllows(p.IdentityProvider, p.Issuer, p.Tenant, p.ClientID) ||
		!rule.MatchesPerson(p.IdentityProvider, p.User, p.ClientID) {
		return nil, nil, nil, 0, "the person no longer matches the policy"
	}
	name := rule.Params["ssh_backend"]
	signer, ok := h.Signers[name]
	if name == "" || !ok {
		return nil, nil, nil, 0, "the policy does not allow SSH certificates"
	}
	ttl := DefaultTTL
	if s := rule.Params["ssh_ttl"]; s != "" {
		d, err := time.ParseDuration(s)
		if err != nil || d <= 0 {
			return nil, nil, nil, 0, "the policy has an invalid ssh_ttl"
		}
		ttl = d
	}
	return rule, signer, slices.Clone(user.SSHPrincipals), ttl, ""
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
