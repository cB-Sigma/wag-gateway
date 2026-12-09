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
//
// For a person (an ID-JAG request) the token instead has sub
// "person@<identity provider>:<user>", subject_type "person", client_id and
// act.sub naming the client acting for the person, idjag_* claims, and
// "https://aws.amazon.com/source_identity" = the user, so CloudTrail records
// the person in every session (including chained ones). The role must come
// from the policy's aws_role_arn, never from role_arn.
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
	sourceIdentityClaim = "https://aws.amazon.com/source_identity"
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
	// SessionTags names attributes sent as session tags (principal tags):
	// of agents workspace, agent_id, registration, tenant; of people user,
	// client, identity_provider; of both policy. A tag that does not apply
	// to the request (or is empty) is left out. The role's trust policy must
	// allow sts:TagSession.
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
	clientChar  = regexp.MustCompile(`[^A-Za-z0-9_-]`)
	// stsHost admits AWS STS endpoints only (global, regional, FIPS,
	// dual-stack, China), not other *.amazonaws.com hosts customers control.
	stsHost = regexp.MustCompile(`^(sts(-fips)?(\.[a-z]{2}(-[a-z]+)+-[0-9])?\.(amazonaws\.com(\.cn)?|api\.aws)` +
		`|vpce-[a-z0-9-]+\.sts\.[a-z]{2}(-[a-z]+)+-[0-9]\.vpce\.amazonaws\.com(\.cn)?)$`)
	tagValue   = regexp.MustCompile(`[^\p{L}\p{Z}\p{N}_.:/=+\-@]`)
	tagSources = map[string]string{"workspace": "wag_workspace", "agent_id": "wag_agent_id", "registration": "wag_registration",
		"tenant": "wag_tenant", "policy": "wag_policy"}
	// personTags are the session tags of a person's session.
	personTags = map[string]bool{"user": true, "client": true, "identity_provider": true, "policy": true}
	// sourceIdentity is what STS accepts as a source identity.
	sourceIdentity = regexp.MustCompile(`^[\w+=,.@-]{2,256}$`)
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
	seenTags := map[string]bool{}
	for _, t := range cfg.SessionTags {
		if seenTags[t] {
			return nil, fmt.Errorf("aws: session tag %q is listed twice", t)
		}
		seenTags[t] = true
		if _, ok := tagSources[t]; !ok && !personTags[t] {
			return nil, fmt.Errorf("aws: unknown session tag %q (known: workspace, agent_id, registration, tenant, policy, user, client, identity_provider)", t)
		}
	}
	return &Backend{
		name: name, cfg: cfg, issuer: issuer, keys: keys, now: time.Now,
		http: &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}, nil
}

// Name implements backend.Backend.
func (b *Backend) Name() string { return b.name }

// SupportsPeople implements backend.PeopleSupporter: a person gets a session
// of the policy's role whose web identity token names the person
// ("person@<identity provider>:<user>") and the client, and whose source
// identity is the user.
func (b *Backend) SupportsPeople() bool { return true }

// PeopleParam names the policy parameter a policy for people must set, so a
// person never gets the agents' default role_arn.
func (b *Backend) PeopleParam() string { return "aws_role_arn" }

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
	if (req.Person == nil) == (req.Grant == nil) {
		return nil, errors.New("aws: a request names exactly one agent or person")
	}
	sessionName, err := SessionName(req)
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
	if p := req.Person; p != nil {
		if p.User == "" || p.ClientID == "" || p.IdentityProvider == "" {
			return nil, errors.New("aws: person request without user, client or identity provider")
		}
		// The subject, session name and source identity rely on these never
		// holding a separator (configuration guarantees it; check anyway).
		if strings.ContainsAny(p.User, "@:+") || strings.ContainsAny(p.IdentityProvider, "@:+") {
			return nil, fmt.Errorf("aws: user %q or identity provider %q contains '@', ':' or '+'", p.User, p.IdentityProvider)
		}
		if req.Params["aws_role_arn"] == "" {
			// The configuration check refuses such a policy; never fall
			// back to the agents' role.
			return nil, fmt.Errorf("aws: policy %q for people has no params.aws_role_arn", req.Policy)
		}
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

// SessionName derives RoleSessionName from the agent or person (see
// personSessionName). For an agent:
// "<registration>@<agent_id>.<hash>", where the hash covers the registration
// and the full subject, so two agents never share a session name however the
// parts are shortened. The agent_id part (dropped if it has characters STS
// does not allow) only makes CloudTrail easier to read.
func SessionName(req *backend.Request) (string, error) {
	if req.Person != nil {
		if req.Grant != nil {
			return "", backend.ErrNotAgent
		}
		return personSessionName(req.Person), nil
	}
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

// personSessionName is "<user>+<client>.<hash>": the user name, the client
// ID without its scheme and with every character but [A-Za-z0-9_-]
// replaced by '-' (so the client part never holds the '.' before the hash),
// each shortened, and a hash of the person's subject and the full client
// ID, so two people (or one person through two clients) never share a
// session name however the parts are shortened. '+' (never in an agent's
// registration) tells people's sessions from agents' in CloudTrail. The
// name is for display: shortened parts are ambiguous, so IAM conditions
// belong on sub and the wag_client tag, not on the session name.
func personSessionName(p *backend.Person) string {
	h := sha256.Sum256([]byte(backend.PersonSubject(p) + "\x00" + p.ClientID))
	sum := hex.EncodeToString(h[:8])
	user := sessionChar.ReplaceAllString(p.User, "-")
	if len(user) > 24 {
		user = user[:24]
	}
	client := p.ClientID
	for _, scheme := range []string{"https://", "http://"} {
		if len(client) >= len(scheme) && strings.EqualFold(client[:len(scheme)], scheme) {
			client = client[len(scheme):]
		}
	}
	client = strings.Trim(clientChar.ReplaceAllString(client, "-"), "-")
	if len(client) > 21 {
		client = strings.TrimRight(client[:21], "-")
	}
	if client != "" {
		client += "."
	}
	return user + "+" + client + sum // at most 24+1+22+16 = 63 characters
}

// SourceIdentity is the source identity of a person's session: the local
// user name, which STS records in CloudTrail for every action of the
// session and of sessions chained from it. A one-character name gets a '+'
// (never part of a user name), as STS needs at least two characters.
func SourceIdentity(p *backend.Person) (string, error) {
	s := p.User
	if len(s) == 1 {
		s += "+"
	}
	// User names are [a-z0-9._-], so this only guards against a change
	// there: never rewrite a person's identity, refuse it.
	if !sourceIdentity.MatchString(s) || strings.HasPrefix(strings.ToLower(s), "aws:") {
		return "", fmt.Errorf("aws: user name %q cannot be an AWS source identity", p.User)
	}
	return s, nil
}

// personClaims are the claims describing a person and the client acting
// for them.
func personClaims(req *backend.Request) (map[string]any, error) {
	p := req.Person
	si, err := SourceIdentity(p)
	if err != nil {
		return nil, err
	}
	c := map[string]any{
		"subject_type": "person", "client_id": p.ClientID, "act": map[string]string{"sub": p.ClientID},
		"idjag_identity_provider": p.IdentityProvider, "idjag_iss": p.Issuer, "idjag_sub": p.Subject,
		"idjag_user": p.User, "idjag_policy": req.Policy, "idjag_resource": req.Resource,
		sourceIdentityClaim: si,
	}
	if p.Tenant != "" {
		c["idjag_tenant"] = p.Tenant
	}
	if p.EmailLink != "" {
		c["idjag_email_link"] = p.EmailLink
	}
	return c, nil
}

// tagValues are the values session tags may take for this request, by
// session_tags name.
func tagValues(req *backend.Request, c map[string]any) map[string]string {
	if p := req.Person; p != nil {
		return map[string]string{"user": p.User, "client": p.ClientID, "identity_provider": p.IdentityProvider, "policy": req.Policy}
	}
	v := map[string]string{}
	for t, claim := range tagSources {
		v[t], _ = c[claim].(string)
	}
	return v
}

func (b *Backend) webIdentityToken(req *backend.Request, role string, life time.Duration) (string, error) {
	now := b.now()
	var c map[string]any
	if req.Person != nil {
		var err error
		if c, err = personClaims(req); err != nil {
			return "", err
		}
		c["sub"] = backend.PersonSubject(req.Person)
	} else {
		var err error
		if c, err = backend.AgentClaims(req); err != nil {
			return "", err
		}
		c["sub"], _ = backend.AgentSubject(req) // an agent request: AgentClaims checked
	}
	name, err := SessionName(req)
	if err != nil {
		return "", err
	}
	c["iss"], c["aud"] = b.issuer, b.cfg.Audience
	c["iat"], c["nbf"], c["exp"], c["jti"] = now.Unix(), now.Unix(), now.Add(life).Unix(), randomID()
	c[rolesClaim] = []string{role}
	c[durationClaim] = int64(min(max(req.TTL, minDuration), maxDuration) / time.Second)
	c[sessionNameClaim] = name
	if len(b.cfg.SessionTags) > 0 {
		tags := map[string][]string{}
		keys := []string{}
		values := tagValues(req, c)
		who := "agent's"
		if req.Person != nil {
			who = "person's"
		}
		for _, t := range b.cfg.SessionTags {
			v := values[t]
			if v == "" {
				continue
			}
			// Never rewrite a value: two different workspaces (or clients)
			// must not end up with the same tag. Refuse what AWS cannot
			// carry instead.
			if tagValue.MatchString(v) || utf8.RuneCountInString(v) > 256 {
				return "", fmt.Errorf("aws: the %s %s cannot be a session tag value (characters or length); remove it from session_tags", who, t)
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

// DefaultRole is role_arn, the role of agent policies without aws_role_arn.
func (b *Backend) DefaultRole() string { return b.cfg.RoleARN }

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
