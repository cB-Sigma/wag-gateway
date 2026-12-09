// Command wag-conformance runs the Workload Authorization Grant (WAG)
// conformance suite against any authorization server.
//
// It serves a mock Workload Identity Provider (discovery document and JWK
// Set) on -listen, reachable by the server under test at -issuer-url, then
// sends valid and invalid grants to -token-endpoint. Configure the server to
// trust -issuer-url (by discovery or JWKS URL) before running; -print-config
// prints the values to configure.
//
//	wag-conformance -issuer-url https://wip.test.example/issuers/conf \
//	  -listen :9443 -tls-cert cert.pem -tls-key key.pem \
//	  -token-endpoint https://as.example.com/token -audience https://as.example.com \
//	  -resource https://mcp.example.com/mcp -claim workspace=wrkspc_conformance
//
// Exit status is 0 if every case passed, 1 if any failed, 2 on usage errors.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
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

func main() { os.Exit(run()) }

func run() int {
	claims := claimFlags{}
	var (
		issuerURL    = flag.String("issuer-url", "", "public issuer identifier of the mock issuer (required)")
		listen       = flag.String("listen", ":9443", "address to serve the mock issuer on (empty: do not serve)")
		tlsCert      = flag.String("tls-cert", "", "TLS certificate for the mock issuer")
		tlsKey       = flag.String("tls-key", "", "TLS key for the mock issuer")
		seed         = flag.String("seed", "", "derive the issuer's first key from this seed (stable JWKS across runs)")
		printConfig  = flag.Bool("print-config", false, "print the issuer URL and JWK Set to configure, then exit")
		tokenURL     = flag.String("token-endpoint", "", "token endpoint of the server under test (required)")
		audience     = flag.String("audience", "", "issuer identifier of the server under test (required)")
		resource     = flag.String("resource", "", "resource the test agent is allowed (required)")
		badResource  = flag.String("disallowed-resource", "https://not-allowed.invalid/mcp", "resource the test agent is not allowed")
		scope        = flag.String("scope", "", "scope the test agent may request")
		badScope     = flag.String("disallowed-scope", "", "scope the test agent may not request")
		subPrefix    = flag.String("subject-prefix", "wimse://conformance.invalid/agent/", "prefix for generated agent subjects")
		tenantClaim  = flag.String("tenant-claim", "", "claim the server pins (enables the tenant-mismatch case)")
		skipRotation = flag.Bool("skip-rotation", false, "skip the key rotation case (server uses an inline JWK Set)")
		wait         = flag.Duration("wait", 0, "wait this long after starting the mock issuer before running")
		asJSON       = flag.Bool("json", false, "print results as JSON")
	)
	flag.Var(claims, "claim", "claim added to every grant, name=value (repeatable)")
	flag.Parse()
	if *issuerURL == "" {
		fmt.Fprintln(os.Stderr, "-issuer-url is required")
		return 2
	}
	var seedBytes []byte
	if *seed != "" {
		seedBytes = []byte(*seed)
	}
	wip, err := mockissuer.New(*issuerURL, seedBytes)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if *printConfig {
		fmt.Printf("issuer: %s\njwks_uri: %s\njwks: %s\n", wip.IssuerURL(), wip.JWKSURL(), wip.JWKS())
		return 0
	}
	if *tokenURL == "" || *audience == "" || *resource == "" {
		fmt.Fprintln(os.Stderr, "-token-endpoint, -audience and -resource are required")
		return 2
	}
	if *listen != "" {
		srv := &http.Server{Addr: *listen, Handler: wip.Handler(), ReadHeaderTimeout: 5 * time.Second}
		go func() {
			var err error
			if *tlsCert != "" {
				err = srv.ListenAndServeTLS(*tlsCert, *tlsKey)
			} else {
				err = srv.ListenAndServe()
			}
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				fmt.Fprintln(os.Stderr, "mock issuer:", err)
				os.Exit(2)
			}
		}()
		defer srv.Close()
	}
	time.Sleep(*wait)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	results, err := conformance.Run(ctx, conformance.Target{
		TokenEndpoint: *tokenURL, Audience: *audience, Resource: *resource, DisallowedResource: *badResource,
		Scope: *scope, DisallowedScope: *badScope, SubjectPrefix: *subPrefix, Claims: claims,
		TenantClaim: *tenantClaim, SkipRotation: *skipRotation,
	}, wip)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	passed, failed, skipped := conformance.Summary(results)
	if *asJSON {
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"results": results, "passed": passed, "failed": failed, "skipped": skipped})
	} else {
		for _, r := range results {
			mark := "PASS"
			switch {
			case r.Skipped:
				mark = "SKIP"
			case !r.Pass:
				mark = "FAIL"
			}
			fmt.Printf("%-4s %-22s %s", mark, r.ID, r.Description)
			if r.Detail != "" {
				fmt.Printf("\n     %s", r.Detail)
			}
			fmt.Println()
		}
		fmt.Printf("\n%d passed, %d failed, %d skipped\n", passed, failed, skipped)
	}
	if failed > 0 {
		return 1
	}
	return 0
}
