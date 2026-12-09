package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/cB-Sigma/wag-gateway/inspect"
	"github.com/cB-Sigma/wag-gateway/internal/conformancecli"
	"github.com/cB-Sigma/wag-gateway/mockissuer"
	"github.com/cB-Sigma/wag-gateway/wag"
	"github.com/cB-Sigma/wag-gateway/wag/keys"
)

func newFlags(name string, stderr io.Writer) (*flag.FlagSet, *bool) {
	fs := flag.NewFlagSet("wag "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "machine-readable output")
	return fs, asJSON
}

// readToken takes the token from the first argument, or stdin for "-" or no
// argument.
func readToken(fs *flag.FlagSet, stdin io.Reader) (string, error) {
	if a := fs.Arg(0); a != "" && a != "-" {
		return strings.TrimSpace(a), nil
	}
	b, err := io.ReadAll(io.LimitReader(bufio.NewReader(stdin), 1<<20))
	if err != nil {
		return "", err
	}
	t := strings.TrimSpace(string(b))
	if t == "" {
		return "", errors.New("no token given (argument or stdin)")
	}
	return t, nil
}

func printJSON(w io.Writer, v any) {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func printFindings(w io.Writer, fs []inspect.Finding) {
	if len(fs) == 0 {
		fmt.Fprintln(w, "no findings")
		return
	}
	for _, f := range fs {
		fmt.Fprintf(w, "%-7s %-20s %s\n", strings.ToUpper(string(f.Severity)), f.Code, f.Message)
	}
}

// --- decode ---

func cmdDecode(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs, asJSON := newFlags("decode", stderr)
	aud := fs.String("aud", "", "expected audience (your authorization server's issuer)")
	maxLife := fs.Duration("max-lifetime", 60*time.Second, "warn when exp - iat exceeds this")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	tok, err := readToken(fs, stdin)
	if err != nil {
		fmt.Fprintln(stderr, "wag decode:", err)
		return 2
	}
	r := inspect.Inspect(tok, inspect.Options{Audience: *aud, MaxLifetime: *maxLife})
	if *asJSON {
		printJSON(stdout, r)
	} else {
		fmt.Fprintln(stdout, "header:")
		printJSON(stdout, r.Header)
		fmt.Fprintln(stdout, "claims:")
		printJSON(stdout, r.Claims)
		for _, k := range []string{"iat", "nbf", "exp", "lifetime"} {
			if v, ok := r.Times[k]; ok {
				fmt.Fprintf(stdout, "%-9s %s\n", k+":", v)
			}
		}
		fmt.Fprintln(stdout, "\nfindings (signature not verified; use wag verify):")
		printFindings(stdout, r.Findings)
	}
	if r.Errors() {
		return 1
	}
	return 0
}

// --- verify ---

func cmdVerify(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs, asJSON := newFlags("verify", stderr)
	issuer := fs.String("issuer", "", "trusted issuer (default: the token's iss — only for debugging)")
	jwksURI := fs.String("jwks-uri", "", "JWKS URL instead of discovery")
	jwksFile := fs.String("jwks-file", "", "JWK Set file instead of discovery")
	aud := fs.String("aud", "", "your authorization server's issuer identifier (required)")
	tenantClaim := fs.String("tenant-claim", "", "pinned tenant claim")
	tenantValue := fs.String("tenant", "", "pinned tenant value")
	profile := fs.String("profile", "wag", "wag or claude-tag")
	algs := fs.String("algs", "ES256", "comma-separated allowed algorithms")
	maxLife := fs.Duration("max-lifetime", 0, "max exp - iat (default 60s; claude-tag 11m)")
	insecure := fs.Bool("insecure-http", false, "allow http issuer and key URLs (local testing)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	tok, err := readToken(fs, stdin)
	if err != nil || *aud == "" {
		fmt.Fprintln(stderr, "wag verify: a token and -aud are required")
		return 2
	}
	iss := *issuer
	if iss == "" {
		r := inspect.Inspect(tok, inspect.Options{})
		iss, _ = r.Claims["iss"].(string)
		fmt.Fprintf(stderr, "wag verify: trusting the token's own iss %q; pass -issuer to pin it\n", iss)
	}
	var src keys.Source
	switch {
	case *jwksFile != "":
		b, err := os.ReadFile(*jwksFile)
		if err == nil {
			src, err = keys.NewStatic(b)
		}
		if err != nil {
			fmt.Fprintln(stderr, "wag verify:", err)
			return 2
		}
	default:
		src, err = keys.NewRemote(keys.RemoteOptions{Issuer: iss, JWKSURI: *jwksURI, Discovery: *jwksURI == "", AllowHTTP: *insecure})
		if err != nil {
			fmt.Fprintln(stderr, "wag verify:", err)
			return 2
		}
	}
	reg := wag.Registration{Name: "cli", Issuer: iss, Keys: src, Algorithms: strings.Split(*algs, ","),
		MaxAssertionLifetime: *maxLife, Profile: wag.Profile(*profile)}
	if *tenantClaim != "" {
		reg.Tenant = &wag.TenantPin{Claim: *tenantClaim, Value: *tenantValue}
	}
	v, err := wag.New([]wag.Registration{reg}, wag.Options{Audiences: []string{*aud}, DisableReplay: true, InsecureAllowHTTPIssuers: *insecure})
	if err != nil {
		fmt.Fprintln(stderr, "wag verify:", err)
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	g, err := v.Check(ctx, tok)
	type result struct {
		Valid       bool          `json:"valid"`
		Error       string        `json:"error,omitempty"`
		Reason      string        `json:"reason,omitempty"`
		Description string        `json:"error_description,omitempty"`
		Agent       *wag.AgentKey `json:"agent,omitempty"`
		Workspace   string        `json:"workspace,omitempty"`
		AgentID     string        `json:"agent_id,omitempty"`
		ExpiresAt   string        `json:"expires_at,omitempty"`
	}
	var res result
	if err != nil {
		e := wag.AsError(err)
		res = result{Error: e.Code, Reason: string(e.Reason), Description: e.ErrorDescription()}
		if e.Err != nil {
			res.Description += " [" + e.Err.Error() + "]"
		}
	} else {
		res = result{Valid: true, Agent: &g.Agent, Workspace: g.Workspace, AgentID: g.AgentID, ExpiresAt: g.ExpiresAt.UTC().Format(time.RFC3339)}
	}
	if *asJSON {
		printJSON(stdout, res)
	} else if res.Valid {
		fmt.Fprintf(stdout, "VALID: agent %s (expires %s)\n", g.Agent.String(), res.ExpiresAt)
	} else {
		fmt.Fprintf(stdout, "INVALID: %s / %s: %s\n", res.Error, res.Reason, res.Description)
	}
	if !res.Valid {
		return 1
	}
	return 0
}

// --- mint ---

type kv map[string]string

func (k kv) String() string { return "" }
func (k kv) Set(s string) error {
	a, b, ok := strings.Cut(s, "=")
	if !ok || a == "" {
		return errors.New("want name=value")
	}
	k[a] = b
	return nil
}

func cmdMint(args []string, stdout, stderr io.Writer) int {
	fs, asJSON := newFlags("mint", stderr)
	claims := kv{}
	iss := fs.String("iss", "https://wip.example.com/issuers/test", "issuer")
	sub := fs.String("sub", "wimse://wip.example.com/issuers/test/agent/agent_1", "agent subject")
	aud := fs.String("aud", "", "audience: your authorization server's issuer (required)")
	life := fs.Duration("lifetime", 45*time.Second, "exp - iat")
	offset := fs.Duration("offset", 0, "shift iat/nbf/exp (negative = in the past)")
	seed := fs.String("seed", "", "derive the signing key from this seed (stable JWKS)")
	alg := fs.String("alg", "ES256", "ES256 or EdDSA; none and HS256 produce broken grants")
	typ := fs.String("typ", "oauth-wag+jwt", "typ header (empty: omit)")
	kid := fs.String("kid", "", "override kid")
	audArray := fs.Bool("aud-array", true, "aud as a one-element array (Anthropic's form)")
	extraAud := fs.String("extra-aud", "", "add a second audience (broken)")
	noJTI := fs.Bool("no-jti", false, "omit jti (broken)")
	cnf := fs.Bool("cnf", false, "add a cnf claim (broken)")
	printJWKS := fs.Bool("print-jwks", false, "print the issuer's JWK Set instead of a grant")
	fs.Var(claims, "claim", "extra string claim name=value (repeatable), e.g. workspace=wrkspc_1; a numeric value is sent as a number")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	var seedBytes []byte
	if *seed != "" {
		seedBytes = []byte(*seed)
	}
	wip, err := mockissuer.New(*iss, seedBytes)
	if err != nil {
		fmt.Fprintln(stderr, "wag mint:", err)
		return 2
	}
	if *alg == "EdDSA" {
		if _, err := wip.AddKey("EdDSA"); err != nil {
			fmt.Fprintln(stderr, "wag mint:", err)
			return 2
		}
	}
	if *printJWKS {
		fmt.Fprintln(stdout, string(wip.JWKS()))
		return 0
	}
	if *aud == "" {
		fmt.Fprintln(stderr, "wag mint: -aud is required")
		return 2
	}
	now := time.Now().Add(*offset)
	c := map[string]any{
		"iss": *iss, "sub": *sub, "iat": now.Unix(), "nbf": now.Add(-15 * time.Second).Unix(),
		"exp": now.Add(*life).Unix(), "jti": strconv.FormatInt(time.Now().UnixNano(), 36),
	}
	switch {
	case *extraAud != "":
		c["aud"] = []string{*aud, *extraAud}
	case *audArray:
		c["aud"] = []string{*aud}
	default:
		c["aud"] = *aud
	}
	if *noJTI {
		delete(c, "jti")
	}
	if *cnf {
		c["cnf"] = map[string]any{"jkt": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"}
	}
	for k, v := range claims {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			c[k] = n
		} else {
			c[k] = v
		}
	}
	h := wip.Header()
	h["alg"] = *alg
	if *typ == "" {
		delete(h, "typ")
	} else {
		h["typ"] = *typ
	}
	if *kid != "" {
		h["kid"] = *kid
	}
	tok, err := wip.Sign(h, c)
	if err != nil {
		fmt.Fprintln(stderr, "wag mint:", err)
		return 2
	}
	if *asJSON {
		printJSON(stdout, map[string]any{"assertion": tok, "jwks": json.RawMessage(wip.JWKS()), "issuer": *iss})
	} else {
		fmt.Fprintln(stdout, tok)
	}
	return 0
}

// noRedirectClient never follows redirects, so a token request (and its
// credentials) goes only to the endpoint given.
var noRedirectClient = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// isLoopback reports whether host is localhost or a loopback IP.
func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// --- mint-idjag ---

// cmdMintIDJAG signs a test ID-JAG (typ oauth-id-jag+jwt) as a mock
// enterprise identity provider: the person -sub may use client -client-id at
// the authorization server -aud.
func cmdMintIDJAG(args []string, stdout, stderr io.Writer) int {
	fs, asJSON := newFlags("mint-idjag", stderr)
	iss := fs.String("iss", "https://idp.example.com", "the identity provider's issuer")
	sub := fs.String("sub", "", "the person's subject at the identity provider (required)")
	aud := fs.String("aud", "", "audience: the authorization server's issuer (required)")
	clientID := fs.String("client-id", "", "the client that may act for the person (required)")
	resource := fs.String("resource", "", "resource claim (optional)")
	scope := fs.String("scope", "", "scope claim (optional)")
	email := fs.String("email", "", "email claim (optional)")
	emailVerified := fs.Bool("email-verified", false, "add email_verified: true")
	tenant := fs.String("tenant", "", "tenant claim (optional)")
	life := fs.Duration("lifetime", 5*time.Minute, "exp - iat")
	seed := fs.String("seed", "", "derive the signing key from this seed (stable JWKS)")
	printJWKS := fs.Bool("print-jwks", false, "print the identity provider's JWK Set instead of an ID-JAG")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	var seedBytes []byte
	if *seed != "" {
		seedBytes = []byte(*seed)
		fmt.Fprintln(stderr, "wag mint-idjag: warning: the key is derived from -seed; anyone who knows the seed can sign ID-JAGs for this issuer (testing only)")
	}
	idp, err := mockissuer.New(*iss, seedBytes)
	if err != nil {
		fmt.Fprintln(stderr, "wag mint-idjag:", err)
		return 2
	}
	if *printJWKS {
		fmt.Fprintln(stdout, string(idp.JWKS()))
		return 0
	}
	if *sub == "" || *aud == "" || *clientID == "" {
		fmt.Fprintln(stderr, "wag mint-idjag: -sub, -aud and -client-id are required")
		return 2
	}
	if *life <= 0 {
		fmt.Fprintln(stderr, "wag mint-idjag: -lifetime must be positive")
		return 2
	}
	ov := map[string]any{"exp": idp.Now().Add(*life).Unix()}
	for k, v := range map[string]string{"resource": *resource, "scope": *scope, "email": *email, "tenant": *tenant} {
		if v != "" {
			ov[k] = v
		}
	}
	if *emailVerified {
		ov["email_verified"] = true
	}
	tok, err := idp.MintIDJAG(*sub, *aud, *clientID, ov)
	if err != nil {
		fmt.Fprintln(stderr, "wag mint-idjag:", err)
		return 2
	}
	if *asJSON {
		printJSON(stdout, map[string]any{"assertion": tok, "jwks": json.RawMessage(idp.JWKS()), "issuer": *iss})
	} else {
		fmt.Fprintln(stdout, tok)
	}
	return 0
}

// --- redeem ---

func cmdRedeem(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs, asJSON := newFlags("redeem", stderr)
	assertion := fs.String("assertion", "-", "the grant, or - for stdin")
	resource := fs.String("resource", "", "RFC 8707 resource")
	scope := fs.String("scope", "", "scope")
	credProcess := fs.Bool("aws-credential-process", false,
		"print only the aws_credentials member (AWS credential_process output) and fail otherwise")
	clientID := fs.String("client-id", "", "authenticate as this client with client_secret_basic (for an ID-JAG)")
	secretFile := fs.String("client-secret-file", "", "file holding the client's secret (with -client-id)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if (*clientID == "") != (*secretFile == "") {
		fmt.Fprintln(stderr, "wag redeem: -client-id and -client-secret-file go together")
		return 2
	}
	var clientSecret string
	if *secretFile != "" {
		raw, err := os.ReadFile(*secretFile)
		if err != nil {
			fmt.Fprintln(stderr, "wag redeem: cannot read the client secret file")
			return 2
		}
		clientSecret = strings.TrimSpace(string(raw))
		if clientSecret == "" {
			fmt.Fprintln(stderr, "wag redeem: the client secret file is empty")
			return 2
		}
	}
	endpoint := fs.Arg(0)
	if endpoint == "" {
		fmt.Fprintln(stderr, "wag redeem: token endpoint URL required")
		return 2
	}
	a := *assertion
	if a == "-" {
		b, err := io.ReadAll(io.LimitReader(stdin, 1<<20))
		if err != nil {
			return 2
		}
		a = strings.TrimSpace(string(b))
	}
	form := url.Values{"grant_type": {inspect.GrantTypeJWTBearer}, "assertion": {a}}
	if *resource != "" {
		form.Set("resource", *resource)
	}
	if *scope != "" {
		form.Set("scope", *scope)
	}
	if *clientID != "" {
		// Never send the client's secret in the clear off this machine.
		u, err := url.Parse(endpoint)
		if err != nil || (u.Scheme != "https" && (u.Scheme != "http" || !isLoopback(u.Hostname()))) {
			fmt.Fprintln(stderr, "wag redeem: with client authentication the token endpoint must be https (or http on a loopback host)")
			return 2
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		fmt.Fprintln(stderr, "wag redeem:", err)
		return 2
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if *clientID != "" {
		// RFC 6749 section 2.3.1: form-encode id and secret before Basic.
		req.SetBasicAuth(url.QueryEscape(*clientID), url.QueryEscape(clientSecret))
	}
	resp, err := noRedirectClient.Do(req)
	if err != nil {
		fmt.Fprintln(stderr, "wag redeem:", err)
		return 1
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var parsed map[string]any
	_ = json.Unmarshal(body, &parsed)
	if *credProcess {
		creds, ok := parsed["aws_credentials"].(map[string]any)
		if resp.StatusCode != http.StatusOK || !ok {
			// Never echo the response: it may hold credentials. The error members are enough.
			fmt.Fprintf(stderr, "wag redeem: HTTP %d %v: %v\n", resp.StatusCode, parsed["error"], parsed["error_description"])
			return 1
		}
		printJSON(stdout, creds)
		return 0
	}
	if *asJSON {
		printJSON(stdout, map[string]any{"status": resp.StatusCode, "body": parsed, "retry_after": resp.Header.Get("Retry-After")})
	} else {
		fmt.Fprintf(stdout, "HTTP %d\n", resp.StatusCode)
		if parsed != nil {
			if at, ok := parsed["access_token"].(string); ok && len(at) > 24 {
				parsed["access_token"] = at[:24] + "... (" + strconv.Itoa(len(at)) + " bytes)"
			}
			if c, ok := parsed["aws_credentials"].(map[string]any); ok {
				c["SecretAccessKey"], c["SessionToken"] = "(hidden; use -json or -aws-credential-process)", "(hidden)"
			}
			printJSON(stdout, parsed)
		} else {
			fmt.Fprintln(stdout, string(body))
		}
		if _, ok := parsed["refresh_token"]; ok {
			fmt.Fprintln(stdout, "WARNING: a refresh_token was issued; WAG forbids refresh tokens")
		}
	}
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

// --- check ---

func cmdCheck(args []string, stdout, stderr io.Writer) int {
	fs, asJSON := newFlags("check", stderr)
	insecure := fs.Bool("insecure-http", false, "accept http:// endpoints (local testing)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	target := fs.Arg(0)
	u, err := url.Parse(target)
	if target == "" || err != nil || u.Host == "" {
		fmt.Fprintln(stderr, "wag check: give an authorization server issuer or MCP server URL")
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	type section struct {
		URL      string            `json:"url"`
		Document map[string]any    `json:"document,omitempty"`
		Findings []inspect.Finding `json:"findings"`
	}
	var out []section
	path := strings.TrimSuffix(u.EscapedPath(), "/")
	base := u.Scheme + "://" + u.Host

	// Protected resource metadata first: if the URL is an MCP server, it
	// names its authorization server.
	asIssuer := target
	prmURL := base + "/.well-known/oauth-protected-resource" + path
	if doc, err := fetchJSON(ctx, prmURL); err == nil {
		s := section{URL: prmURL, Document: doc, Findings: inspect.LintProtectedResource(doc, target)}
		out = append(out, s)
		if as, _ := doc["authorization_servers"].([]any); len(as) > 0 {
			asIssuer, _ = as[0].(string)
		}
	}
	au, err := url.Parse(asIssuer)
	if err != nil || au.Host == "" {
		fmt.Fprintln(stderr, "wag check: invalid authorization server", asIssuer)
		return 1
	}
	asPath := strings.TrimSuffix(au.EscapedPath(), "/")
	candidates := []string{
		au.Scheme + "://" + au.Host + "/.well-known/oauth-authorization-server" + asPath,
		strings.TrimSuffix(asIssuer, "/") + "/.well-known/openid-configuration",
	}
	found := false
	for _, c := range candidates {
		doc, err := fetchJSON(ctx, c)
		if err != nil {
			continue
		}
		out = append(out, section{URL: c, Document: doc, Findings: inspect.LintASMetadata(doc, asIssuer)})
		found = true
		break
	}
	if !found {
		out = append(out, section{URL: candidates[0], Findings: []inspect.Finding{{Severity: inspect.Error, Code: "metadata_missing",
			Message: "no RFC 8414 or OpenID metadata found for " + asIssuer}}})
	}
	failed := false
	for i := range out {
		for j, f := range out[i].Findings {
			if *insecure && f.Code == "token_endpoint" && strings.HasPrefix(fmt.Sprint(out[i].Document["token_endpoint"]), "http://") {
				out[i].Findings[j].Severity = inspect.Warning
			}
		}
	}
	for _, s := range out {
		for _, f := range s.Findings {
			if f.Severity == inspect.Error {
				failed = true
			}
		}
	}
	if *asJSON {
		printJSON(stdout, map[string]any{"ok": !failed, "sections": out})
	} else {
		for _, s := range out {
			fmt.Fprintln(stdout, "==", s.URL)
			printFindings(stdout, s.Findings)
		}
	}
	if failed {
		return 1
	}
	return 0
}

func fetchJSON(ctx context.Context, u string) (map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	var m map[string]any
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&m); err != nil {
		return nil, err
	}
	return m, nil
}

// --- conformance ---

func cmdConformance(args []string, stdout, stderr io.Writer) int {
	return conformancecli.Run(args, stdout, stderr)
}
