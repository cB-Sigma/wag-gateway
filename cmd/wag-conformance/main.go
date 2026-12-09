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
	"os"

	"github.com/cB-Sigma/wag-gateway/internal/conformancecli"
)

func main() { os.Exit(conformancecli.Run(os.Args[1:], os.Stdout, os.Stderr)) }
