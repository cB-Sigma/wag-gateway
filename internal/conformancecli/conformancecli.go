// Package conformancecli is the command-line front end of the conformance
// suite, shared by wag-conformance and wag conformance.
package conformancecli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/cB-Sigma/wag-gateway/conformance"
	"github.com/cB-Sigma/wag-gateway/mockissuer"
)

type claimFlags map[string]any

func (c claimFlags) String() string { return "" }
func (c claimFlags) Set(s string) error {
	k, v, ok := strings.Cut(s, "=")
	if !ok || k == "" {
		return errors.New("want name=value")
	}
	c[k] = v
	return nil
}

// Run executes the suite with command-line args and returns the exit status:
// 0 all passed, 1 a case failed, 2 usage or setup error.
func Run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("conformance", flag.ContinueOnError)
	fs.SetOutput(stderr)
	claims := claimFlags{}
	var (
		issuerURL    = fs.String("issuer-url", "", "public issuer identifier of the mock issuer (required)")
		listen       = fs.String("listen", ":9443", "address to serve the mock issuer on (empty: do not serve)")
		tlsCert      = fs.String("tls-cert", "", "TLS certificate for the mock issuer")
		tlsKey       = fs.String("tls-key", "", "TLS key for the mock issuer")
		seed         = fs.String("seed", "", "derive the issuer's first key from this seed (stable JWKS across runs)")
		printConfig  = fs.Bool("print-config", false, "print the issuer URL and JWK Set to configure, then exit")
		tokenURL     = fs.String("token-endpoint", "", "token endpoint of the server under test (required)")
		audience     = fs.String("audience", "", "issuer identifier of the server under test (required)")
		resource     = fs.String("resource", "", "resource the test agent is allowed (required)")
		badResource  = fs.String("disallowed-resource", "https://not-allowed.invalid/mcp", "resource the test agent is not allowed")
		scope        = fs.String("scope", "", "scope the test agent may request")
		badScope     = fs.String("disallowed-scope", "", "scope the test agent may not request")
		subPrefix    = fs.String("subject-prefix", "wimse://conformance.invalid/agent/", "prefix for generated agent subjects")
		tenantClaim  = fs.String("tenant-claim", "", "claim the server pins (enables the tenant-mismatch case)")
		skipRotation = fs.Bool("skip-rotation", false, "skip the key rotation case (server uses an inline JWK Set)")
		wait         = fs.Duration("wait", 0, "wait this long after starting the mock issuer before running")
		asJSON       = fs.Bool("json", false, "print results as JSON")
		idjagIssuer  = fs.String("idjag-issuer-url", "", "ID-JAG: issuer of the mock enterprise identity provider, served next to the mock WIP (default: -issuer-url + \"/idp\")")
		idjagSub     = fs.String("idjag-subject", "", "ID-JAG: a person's sub the server links to a local user (enables the ID-JAG cases)")
		idjagClient  = fs.String("idjag-client-id", "", "ID-JAG: a client_secret_basic client allowed to act for that person")
		idjagSecret  = fs.String("idjag-client-secret-file", "", "ID-JAG: file holding that client's secret")
		idjagRes     = fs.String("idjag-resource", "", "ID-JAG: resource the person may reach with that client")
	)
	fs.Var(claims, "claim", "claim added to every grant, name=value (repeatable)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *issuerURL == "" {
		fmt.Fprintln(stderr, "-issuer-url is required")
		return 2
	}
	var seedBytes []byte
	if *seed != "" {
		seedBytes = []byte(*seed)
	}
	wip, err := mockissuer.New(*issuerURL, seedBytes)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if *idjagIssuer == "" {
		*idjagIssuer = strings.TrimSuffix(*issuerURL, "/") + "/idp"
	}
	var idpSeed []byte
	if seedBytes != nil {
		idpSeed = append([]byte("idp:"), seedBytes...)
	}
	idp, err := mockissuer.New(*idjagIssuer, idpSeed)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if *printConfig {
		fmt.Fprintf(stdout, "issuer: %s\njwks_uri: %s\njwks: %s\n", wip.IssuerURL(), wip.JWKSURL(), wip.JWKS())
		fmt.Fprintf(stdout, "\n# ID-JAG: the enterprise identity provider\nidentity_provider_issuer: %s\njwks_uri: %s\njwks: %s\n", idp.IssuerURL(), idp.JWKSURL(), idp.JWKS())
		return 0
	}
	if *tokenURL == "" || *audience == "" || *resource == "" {
		fmt.Fprintln(stderr, "-token-endpoint, -audience and -resource are required")
		return 2
	}
	if *listen != "" {
		srv := &http.Server{Addr: *listen, Handler: mockissuer.Serve(wip, idp), ReadHeaderTimeout: 5 * time.Second}
		go func() {
			var err error
			if *tlsCert != "" {
				err = srv.ListenAndServeTLS(*tlsCert, *tlsKey)
			} else {
				err = srv.ListenAndServe()
			}
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				fmt.Fprintln(stderr, "mock issuer:", err)
			}
		}()
		defer srv.Close()
	}
	time.Sleep(*wait)

	var idjag *conformance.IDJAGTarget
	if n := countSet(*idjagSub, *idjagClient, *idjagSecret, *idjagRes); n != 0 && n != 4 ||
		n == 0 && idjagIssuerSet(fs) {
		fmt.Fprintln(stderr, "the ID-JAG cases need all of -idjag-subject, -idjag-client-id, -idjag-client-secret-file and -idjag-resource")
		return 2
	}
	if strings.TrimSuffix(*idjagIssuer, "/") == strings.TrimSuffix(*issuerURL, "/") {
		fmt.Fprintln(stderr, "-idjag-issuer-url must differ from -issuer-url: an issuer is either kind, not both")
		return 2
	}
	if *idjagSub != "" {
		b, err := os.ReadFile(*idjagSecret) //nolint:gosec // operator-supplied path
		if err != nil || *idjagClient == "" || *idjagRes == "" {
			fmt.Fprintln(stderr, "-idjag-subject needs -idjag-client-id, a readable -idjag-client-secret-file and -idjag-resource")
			return 2
		}
		idjag = &conformance.IDJAGTarget{IDP: idp, Subject: *idjagSub, ClientID: *idjagClient,
			ClientSecret: strings.TrimRight(string(b), "\r\n"), Resource: *idjagRes}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	results, err := conformance.Run(ctx, conformance.Target{
		TokenEndpoint: *tokenURL, Audience: *audience, Resource: *resource, DisallowedResource: *badResource,
		Scope: *scope, DisallowedScope: *badScope, SubjectPrefix: *subPrefix, Claims: claims,
		TenantClaim: *tenantClaim, SkipRotation: *skipRotation, IDJAG: idjag,
	}, wip)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	passed, failed, skipped := conformance.Summary(results)
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(map[string]any{"results": results, "passed": passed, "failed": failed, "skipped": skipped})
	} else {
		for _, r := range results {
			mark := "PASS"
			switch {
			case r.Skipped:
				mark = "SKIP"
			case !r.Pass:
				mark = "FAIL"
			}
			fmt.Fprintf(stdout, "%-4s %-22s %s", mark, r.ID, r.Description)
			if r.Detail != "" {
				fmt.Fprintf(stdout, "\n     %s", r.Detail)
			}
			fmt.Fprintln(stdout)
		}
		fmt.Fprintf(stdout, "\n%d passed, %d failed, %d skipped\n", passed, failed, skipped)
	}
	if failed > 0 {
		return 1
	}
	return 0
}

func countSet(vals ...string) int {
	n := 0
	for _, v := range vals {
		if v != "" {
			n++
		}
	}
	return n
}

func idjagIssuerSet(fs *flag.FlagSet) bool {
	set := false
	fs.Visit(func(f *flag.Flag) { set = set || f.Name == "idjag-issuer-url" })
	return set
}
