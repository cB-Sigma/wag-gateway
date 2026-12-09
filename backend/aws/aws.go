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
// plus the wag_* claims describing the agent, the claims AWS STS documents
// for an identity provider to bind a web identity token (see the
// AssumeRoleWithWebIdentity API reference):
//
//	https://aws.amazon.com/roles              [the policy's role]: STS refuses any other role
//	https://aws.amazon.com/session_duration   the policy's TTL: shortens a session, never lengthens it
//	https://aws.amazon.com/role_session_name  the session name: STS refuses any other
//
// and,
// if session_tags is set, "https://aws.amazon.com/tags" with principal tags
// taken from the agent's claims.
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
	"unicode/utf8"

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
	rolesClaim          = "https://aws.amazon.com/roles"
	durationClaim       = "https://aws.amazon.com/session_duration"
	sessionNameClaim    = "https://aws.amazon.com/role_session_name"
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
	// AllowHTTP permits an http STS endpoint and hosts other than AWS's own
	// (local emulators; set from insecure_dev, never from YAML).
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
	// stsHost admits AWS STS endpoints only (global, regional, FIPS,
	// dual-stack, China), not other *.amazonaws.com hosts customers control.
	stsHost = regexp.MustCompile(`^(sts(-fips)?(\.[a-z]{2}(-[a-z]+)+-[0-9])?\.(amazonaws\.com(\.cn)?|api\.aws)` +
		`|vpce-[a-z0-9-]+\.sts\.[a-z]{2}(-[a-z]+)+-[0-9]\.vpce\.amazonaws\.com(\.cn)?)$`)
	tagValue   = regexp.MustCompile(`[^\p{L}\p{Z}\p{N}_.:/=+\-@]`)
	tagSources = map[string]string{"workspace": "wag_workspace", "agent_id": "wag_agent_id", "registration": "wag_registration",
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
			if strings.HasPrefix(cfg.Region, "cn-") {
				cfg.STSEndpoint += ".cn"
			}
		}
	}
	u, err := url.Parse(cfg.STSEndpoint)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		(u.Scheme != "https" && (u.Scheme != "http" || !cfg.AllowHTTP)) {
		return nil, errors.New("aws: sts_endpoint must be an https URL without query or credentials")
	}
	if h := strings.ToLower(u.Hostname()); !cfg.AllowHTTP && !stsHost.MatchString(h) {
		// Every web identity token sent there is exchangeable at real STS.
		return nil, fmt.Errorf("aws: sts_endpoint host %q is not an AWS STS endpoint (other hosts need insecure_dev)", h)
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
	for k, v := range params {
		if v == "" {
			// An unset template variable must not silently mean "no restriction".
			return fmt.Errorf("aws: param %q is empty", k)
		}
		switch k {
		case "aws_role_arn":
		case "aws_session_policy", "aws_policy_arns":
			if b.cfg.Output == OutputWebIdentityToken {
				// The agent calls STS itself and could simply leave them out.
				return fmt.Errorf("aws: %s cannot be enforced with output: web_identity_token; use output: credentials", k)
			}
		default:
			return fmt.Errorf("aws: unknown param %q (known: aws_role_arn, aws_session_policy, aws_policy_arns)", k)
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
		if len(p) > maxSessionPolicy || !json.Valid([]byte(p)) || !strings.HasPrefix(strings.TrimSpace(p), "{") {
			return errors.New("aws: aws_session_policy must be a JSON policy document (an object) of at most 2048 bytes")
		}
	}
	if _, err := policyARNs(params["aws_policy_arns"]); err != nil {
		return err
	}
	// Both modes yield STS sessions, which last at least 15 minutes.
	if ttl < minDuration {
		return fmt.Errorf("aws: token_ttl %s is below STS's minimum session of 15m; raise token_ttl (and max_token_ttl)", ttl)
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
	sessionName, err := SessionName(req) // refuses requests that are not for an agent
	if err != nil {
		return nil, err
	}
	if err := b.CheckPolicy(req.Policy, req.TTL, req.Params); err != nil {
		return nil, err
	}
	role := b.cfg.RoleARN
	if r := req.Params["aws_role_arn"]; r != "" {
		role = r
	}
	if b.cfg.Output == OutputWebIdentityToken {
		// The token itself lives at most 5 minutes; sessions the agent
		// creates with it are bound to the role and the policy's TTL by the
		// role and session_duration claims.
		life := min(req.TTL, webIdentityLifetime)
		tok, err := b.webIdentityToken(req, role, life)
		if err != nil {
			return nil, err
		}
		return &backend.Token{AccessToken: tok, TokenType: "N_A", ExpiresIn: life,
			IssuedTokenType: tokenTypeJWT, Extra: map[string]any{"aws_role_arn": role}}, nil
	}

	tok, err := b.webIdentityToken(req, role, webIdentityLifetime)
	if err != nil {
		return nil, err
	}
	duration := req.TTL.Truncate(time.Second)
	form := url.Values{
		"Action":           {"AssumeRoleWithWebIdentity"},
		"Version":          {"2011-06-15"},
		"RoleArn":          {role},
		"RoleSessionName":  {sessionName},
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
		// STS's clock may run ahead of ours; never report beyond what was asked.
		AccessToken: creds.SessionToken, TokenType: "N_A", ExpiresIn: min(exp, duration),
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

// SessionName derives RoleSessionName from the agent:
// "<registration>@<agent_id>.<hash>", where the hash covers the registration
// and the full subject, so two agents never share a session name however the
// parts are shortened. The agent_id part (dropped if it has characters STS
// does not allow) only makes CloudTrail easier to read.
func SessionName(req *backend.Request) (string, error) {
	sub, err := backend.AgentSubject(req)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256([]byte(sub))
	sum := hex.EncodeToString(h[:8])
	reg := sessionChar.ReplaceAllString(req.Registration, "-")
	if len(reg) > 20 {
		reg = reg[:20]
	}
	id := req.Grant.AgentID
	if sessionChar.MatchString(id) {
		id = ""
	}
	if len(id) > 24 {
		id = id[:24]
	}
	if id != "" {
		id += "."
	}
	return reg + "@" + id + sum, nil // at most 20+1+25+16 = 62 characters
}

func (b *Backend) webIdentityToken(req *backend.Request, role string, life time.Duration) (string, error) {
	now := b.now()
	c, err := backend.AgentClaims(req)
	if err != nil {
		return "", err
	}
	sub, _ := backend.AgentSubject(req) // an agent request: AgentClaims checked
	name, _ := SessionName(req)
	c["iss"], c["sub"], c["aud"] = b.issuer, sub, b.cfg.Audience
	c["iat"], c["nbf"], c["exp"], c["jti"] = now.Unix(), now.Unix(), now.Add(life).Unix(), randomID()
	c[rolesClaim] = []string{role}
	c[durationClaim] = int64(min(max(req.TTL, minDuration), maxDuration) / time.Second)
	c[sessionNameClaim] = name
	if len(b.cfg.SessionTags) > 0 {
		tags := map[string][]string{}
		keys := []string{}
		for _, t := range b.cfg.SessionTags {
			v, _ := c[tagSources[t]].(string)
			if v == "" {
				continue
			}
			// Never rewrite a value: two different workspaces must not end
			// up with the same tag. Refuse what AWS cannot carry instead.
			if tagValue.MatchString(v) || utf8.RuneCountInString(v) > 256 {
				return "", fmt.Errorf("aws: the agent's %s cannot be a session tag value (characters or length); remove it from session_tags", t)
			}
			tags["wag_"+t] = []string{v}
			keys = append(keys, "wag_"+t)
		}
		if len(keys) > 0 {
			tc := map[string]any{"principal_tags": tags}
			if b.cfg.TransitiveTags {
				tc["transitive_tag_keys"] = keys
			}
			c[tagsClaim] = tc
		}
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
		case resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests:
			return nil, backend.Temporary(err)
		}
		switch e.Error.Code {
		case "IDPCommunicationError", "Throttling":
			return nil, backend.Temporary(err) // STS could not reach the gateway's keys, or is busy
		case "InvalidIdentityToken", "ExpiredTokenException", "ValidationError", "MalformedPolicyDocument",
			"PackedPolicyTooLarge", "RegionDisabledException":
			// The gateway's token or configuration (audience, OIDC provider,
			// keys, clock, policy): server_error, not the agent's fault.
			return nil, err
		}
		if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusForbidden {
			return nil, backend.Refused(err) // AccessDenied, IDPRejectedClaim: the trust policy refused this agent
		}
		return nil, err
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

// RoleFor is the role a policy with these params assumes.
func (b *Backend) RoleFor(params map[string]string) string {
	if r := params["aws_role_arn"]; r != "" {
		return r
	}
	return b.cfg.RoleARN
}

// Restricts reports whether a policy with these params narrows its session
// (inline session policy or managed policy ARNs).
func (b *Backend) Restricts(params map[string]string) bool {
	return params["aws_session_policy"] != "" || params["aws_policy_arns"] != ""
}

// TagsPolicy reports whether sessions carry the wag_policy tag, so a role's
// trust policy can tell the gateway's policies apart.
func (b *Backend) TagsPolicy() bool {
	for _, t := range b.cfg.SessionTags {
		if t == "policy" {
			return true
		}
	}
	return false
}
