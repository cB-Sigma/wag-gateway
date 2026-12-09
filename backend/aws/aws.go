// Package aws is a backend for AWS IAM. IAM trusts the gateway as an OpenID
// Connect identity provider (its issuer, discovery document and JWKS). For an
// admitted agent the gateway signs a short web identity token for that agent
// and calls STS AssumeRoleWithWebIdentity, which needs no AWS credentials, so
// no AWS key is stored anywhere. The agent receives temporary credentials for
// the policy's role, or, with output: web_identity_token, the token itself to
// present to STS.
//
// The web identity token:
//
//	iss  the gateway's issuer
//	sub  "<registration>:<agent sub>"   (condition on it in the role's trust policy)
//	aud  the configured audience (default "sts.amazonaws.com")
//	exp  at most 5 minutes after iat
//
// plus the wag_* claims describing the agent, and, if session_tags is set, the
// "https://aws.amazon.com/tags" claim with principal tags taken from the
// agent's claims.
package aws

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/cB-Sigma/wag-gateway/backend"
	"github.com/cB-Sigma/wag-gateway/signing"
)

// Output modes.
const (
	OutputCredentials      = "credentials"
	OutputWebIdentityToken = "web_identity_token"

	// IssuedTokenTypeCredentials marks a response whose aws_credentials member
	// holds temporary AWS credentials.
	IssuedTokenTypeCredentials = "urn:wag-gateway:token-type:aws-credentials"
	tokenTypeJWT               = "urn:ietf:params:oauth:token-type:jwt"

	// STS limits for AssumeRoleWithWebIdentity.
	minDuration = 15 * time.Minute
	maxDuration = 12 * time.Hour
	// Lifetime of the web identity token the gateway signs for its own STS call.
	webIdentityLifetime = 5 * time.Minute
	tagsClaim           = "https://aws.amazon.com/tags"
	maxSessionPolicy    = 2048
)

// Config is the backend configuration.
type Config struct {
	// STSEndpoint defaults to https://sts.<region>.amazonaws.com when Region
	// is set, otherwise https://sts.amazonaws.com.
	STSEndpoint string `yaml:"sts_endpoint"`
	Region      string `yaml:"region"`
	// Audience of the web identity token: a client ID of the IAM OIDC
	// provider. Default "sts.amazonaws.com".
	Audience string `yaml:"audience"`
	// RoleARN is the default role; a policy may set params.aws_role_arn.
	RoleARN string `yaml:"role_arn"`
	// Output is "credentials" (default) or "web_identity_token".
	Output string `yaml:"output"`
	// SessionTags names agent attributes sent as session tags (principal
	// tags): workspace, agent_id, registration, tenant, policy. The role's
	// trust policy must allow sts:TagSession.
	SessionTags []string `yaml:"session_tags"`
	// TransitiveTags marks the session tags transitive (role chaining).
	TransitiveTags bool `yaml:"transitive_tags"`
	// AllowHTTP permits an http STS endpoint (local emulators; needs insecure_dev).
	AllowHTTP bool `yaml:"-"`
}

// Backend issues AWS credentials.
type Backend struct {
	name   string
	cfg    Config
	issuer string
	keys   *signing.Keyset
	http   *http.Client
	now    func() time.Time
}

var (
	roleARN     = regexp.MustCompile(`^arn:aws[a-z-]*:iam::[0-9]{12}:role/[\w+=,.@/-]{1,512}$`)
	policyARN   = regexp.MustCompile(`^arn:aws[a-z-]*:iam::([0-9]{12}|aws):policy/[\w+=,.@/-]{1,512}$`)
	region      = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]$`)
	sessionChar = regexp.MustCompile(`[^\w+=,.@-]`)
	tagValue    = regexp.MustCompile(`[^\p{L}\p{Z}\p{N}_.:/=+\-@]`)
	tagSources  = map[string]string{"workspace": "wag_workspace", "agent_id": "wag_agent_id", "registration": "wag_registration",
		"tenant": "wag_tenant", "policy": "wag_policy"}
)

// New validates the configuration.
func New(name string, cfg Config, issuer string, keys *signing.Keyset) (*Backend, error) {
	if keys == nil || issuer == "" {
		return nil, errors.New("aws: needs the gateway's issuer and signing keys")
	}
	if _, alg := keys.Active(); alg != jose.ES256 {
		// AWS STS accepts RSA and ECDSA signatures only (ES256 here), not EdDSA.
		return nil, fmt.Errorf("aws: AWS STS needs ES256 tokens; the gateway signs with %s (use an ES256 signing key)", alg)
	}
	if cfg.Region != "" && !region.MatchString(cfg.Region) {
		return nil, fmt.Errorf("aws: invalid region %q", cfg.Region)
	}
	if cfg.STSEndpoint == "" {
		cfg.STSEndpoint = "https://sts.amazonaws.com"
		if cfg.Region != "" {
			cfg.STSEndpoint = "https://sts." + cfg.Region + ".amazonaws.com"
		}
	}
	u, err := url.Parse(cfg.STSEndpoint)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		(u.Scheme != "https" && (u.Scheme != "http" || !cfg.AllowHTTP)) {
		return nil, errors.New("aws: sts_endpoint must be an https URL without query or credentials")
	}
	if cfg.Audience == "" {
		cfg.Audience = "sts.amazonaws.com"
	}
	if cfg.RoleARN != "" && !roleARN.MatchString(cfg.RoleARN) {
		return nil, fmt.Errorf("aws: invalid role_arn %q", cfg.RoleARN)
	}
	switch cfg.Output {
	case "":
		cfg.Output = OutputCredentials
	case OutputCredentials, OutputWebIdentityToken:
	default:
		return nil, fmt.Errorf("aws: output must be credentials or web_identity_token (got %q)", cfg.Output)
	}
	for _, t := range cfg.SessionTags {
		if _, ok := tagSources[t]; !ok {
			return nil, fmt.Errorf("aws: unknown session tag %q (known: workspace, agent_id, registration, tenant, policy)", t)
		}
	}
	return &Backend{
		name: name, cfg: cfg, issuer: issuer, keys: keys, now: time.Now,
		http: &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}, nil
}

// Name implements backend.Backend.
func (b *Backend) Name() string { return b.name }

// ReservedAudiences implements backend.AudienceReserver: a gateway access
// token for the STS audience would be a web identity token for every role
// that trusts the gateway.
func (b *Backend) ReservedAudiences() []string { return []string{b.cfg.Audience} }

// CheckPolicy implements backend.PolicyChecker.
func (b *Backend) CheckPolicy(_ string, ttl time.Duration, params map[string]string) error {
	for k := range params {
		switch k {
		case "aws_role_arn", "aws_session_policy", "aws_policy_arns":
		default:
			if strings.HasPrefix(k, "aws_") {
				return fmt.Errorf("aws: unknown param %q", k)
			}
		}
	}
	role := b.cfg.RoleARN
	if r, ok := params["aws_role_arn"]; ok {
		if !roleARN.MatchString(r) {
			return fmt.Errorf("aws: invalid aws_role_arn %q", r)
		}
		role = r
	}
	if role == "" {
		return errors.New("aws: no role: set role_arn on the backend or params.aws_role_arn on the policy")
	}
	if p, ok := params["aws_session_policy"]; ok {
		if len(p) > maxSessionPolicy || !json.Valid([]byte(p)) {
			return errors.New("aws: aws_session_policy must be a JSON policy document of at most 2048 bytes")
		}
	}
	if _, err := policyARNs(params["aws_policy_arns"]); err != nil {
		return err
	}
	if b.cfg.Output == OutputCredentials && ttl < minDuration {
		return fmt.Errorf("aws: token_ttl %s is below STS's minimum session of 15m; raise token_ttl (and max_token_ttl) or use output: web_identity_token", ttl)
	}
	if ttl > maxDuration {
		return errors.New("aws: token_ttl above STS's maximum of 12h")
	}
	return nil
}

func policyARNs(s string) ([]string, error) {
	if s == "" {
		return nil, nil
	}
	var out []string
	for _, a := range strings.Split(s, ",") {
		a = strings.TrimSpace(a)
		if !policyARN.MatchString(a) {
			return nil, fmt.Errorf("aws: invalid policy ARN %q in aws_policy_arns", a)
		}
		out = append(out, a)
	}
	if len(out) > 10 {
		return nil, errors.New("aws: at most 10 aws_policy_arns")
	}
	return out, nil
}

// Issue implements backend.Backend.
func (b *Backend) Issue(ctx context.Context, req *backend.Request) (*backend.Token, error) {
	if err := b.CheckPolicy(req.Policy, req.TTL, req.Params); err != nil {
		return nil, err
	}
	role := b.cfg.RoleARN
	if r := req.Params["aws_role_arn"]; r != "" {
		role = r
	}
	if b.cfg.Output == OutputWebIdentityToken {
		life := min(req.TTL, webIdentityLifetime)
		tok, err := b.webIdentityToken(req, life)
		if err != nil {
			return nil, err
		}
		return &backend.Token{AccessToken: tok, TokenType: "N_A", ExpiresIn: life, Scopes: []string{},
			IssuedTokenType: tokenTypeJWT, Extra: map[string]any{"aws_role_arn": role}}, nil
	}

	tok, err := b.webIdentityToken(req, webIdentityLifetime)
	if err != nil {
		return nil, err
	}
	duration := req.TTL.Truncate(time.Second)
	form := url.Values{
		"Action":           {"AssumeRoleWithWebIdentity"},
		"Version":          {"2011-06-15"},
		"RoleArn":          {role},
		"RoleSessionName":  {SessionName(req)},
		"WebIdentityToken": {tok},
		"DurationSeconds":  {strconv.FormatInt(int64(duration/time.Second), 10)},
	}
	if p := req.Params["aws_session_policy"]; p != "" {
		form.Set("Policy", p)
	}
	arns, _ := policyARNs(req.Params["aws_policy_arns"])
	for i, a := range arns {
		form.Set(fmt.Sprintf("PolicyArns.member.%d.arn", i+1), a)
	}
	creds, err := b.assume(ctx, form)
	if err != nil {
		return nil, err
	}
	exp := creds.Expiration.Sub(b.now())
	if exp <= 0 || exp > duration+time.Minute {
		return nil, fmt.Errorf("aws: STS returned credentials expiring at %s, outside the requested %s", creds.Expiration.Format(time.RFC3339), duration)
	}
	return &backend.Token{
		AccessToken: creds.SessionToken, TokenType: "N_A", ExpiresIn: exp, Scopes: []string{},
		IssuedTokenType: IssuedTokenTypeCredentials,
		Extra: map[string]any{
			// The credential_process format of the AWS SDKs and CLI.
			"aws_credentials": map[string]any{
				"Version": 1, "AccessKeyId": creds.AccessKeyID, "SecretAccessKey": creds.SecretAccessKey,
				"SessionToken": creds.SessionToken, "Expiration": creds.Expiration.UTC().Format(time.RFC3339),
			},
			"aws_role_arn": role,
		},
	}, nil
}

// SessionName derives RoleSessionName from the agent: the agent_id claim when
// it fits STS's character set, else a hash of the subject, prefixed by the
// registration. It appears in CloudTrail and the assumed-role ARN.
func SessionName(req *backend.Request) string {
	id := req.Grant.AgentID
	if id == "" || sessionChar.MatchString(id) {
		h := sha256.Sum256([]byte(req.Agent.Subject))
		id = hex.EncodeToString(h[:8])
	}
	n := sessionChar.ReplaceAllString(req.Registration, "-") + "@" + id
	if len(n) > 64 {
		n = n[:64]
	}
	if len(n) < 2 {
		n += "--"
	}
	return n
}

func (b *Backend) webIdentityToken(req *backend.Request, life time.Duration) (string, error) {
	now := b.now()
	c := backend.AgentClaims(req)
	c["iss"], c["sub"], c["aud"] = b.issuer, backend.AgentSubject(req), b.cfg.Audience
	c["iat"], c["nbf"], c["exp"], c["jti"] = now.Unix(), now.Unix(), now.Add(life).Unix(), randomID()
	if len(b.cfg.SessionTags) > 0 {
		tags := map[string][]string{}
		var keys []string
		for _, t := range b.cfg.SessionTags {
			v, _ := c[tagSources[t]].(string)
			if v == "" {
				continue
			}
			v = tagValue.ReplaceAllString(v, "_")
			if len(v) > 256 {
				v = v[:256]
			}
			tags["wag_"+t] = []string{v}
			keys = append(keys, "wag_"+t)
		}
		tc := map[string]any{"principal_tags": tags}
		if b.cfg.TransitiveTags {
			tc["transitive_tag_keys"] = keys
		}
		c[tagsClaim] = tc
	}
	return b.keys.Sign("JWT", c)
}

type credentials struct {
	AccessKeyID     string    `xml:"AccessKeyId"`
	SecretAccessKey string    `xml:"SecretAccessKey"`
	SessionToken    string    `xml:"SessionToken"`
	Expiration      time.Time `xml:"Expiration"`
}

func (b *Backend) assume(ctx context.Context, form url.Values) (*credentials, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.cfg.STSEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	resp, err := b.http.Do(req)
	if err != nil {
		return nil, backend.Temporary(fmt.Errorf("aws: sts: %w", err))
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, backend.Temporary(fmt.Errorf("aws: sts: %w", err))
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error struct {
				Code    string `xml:"Code"`
				Message string `xml:"Message"`
			} `xml:"Error"`
		}
		_ = xml.Unmarshal(body, &e)
		err := fmt.Errorf("aws: sts: status %d %s: %s", resp.StatusCode, e.Error.Code, firstLine(e.Error.Message))
		switch {
		case resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests || e.Error.Code == "IDPCommunicationError" ||
			e.Error.Code == "Throttling":
			return nil, backend.Temporary(err)
		case resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusForbidden:
			return nil, backend.Refused(err)
		default:
			return nil, err
		}
	}
	var out struct {
		Result struct {
			Credentials credentials `xml:"Credentials"`
		} `xml:"AssumeRoleWithWebIdentityResult"`
	}
	if err := xml.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("aws: sts: unreadable response: %w", err)
	}
	c := &out.Result.Credentials
	if c.AccessKeyID == "" || c.SecretAccessKey == "" || c.SessionToken == "" || c.Expiration.IsZero() {
		return nil, errors.New("aws: sts: response without complete credentials")
	}
	return c, nil
}

func firstLine(s string) string {
	s, _, _ = strings.Cut(s, "\n")
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

func randomID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
