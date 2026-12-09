// Command wag is a toolbox for Workload Authorization Grants (WAG).
//
//	wag decode [token|-]            show header and claims and flag every rule the grant breaks
//	wag verify [token|-]            verify against the real issuer (discovery or JWKS)
//	wag mint                        sign test grants, valid or deliberately broken
//	wag mint-idjag                  sign a test ID-JAG as a mock identity provider
//	wag redeem <token-endpoint>     run a jwt-bearer token request and show the response
//	wag check <url>                 lint AS metadata and MCP protected-resource metadata
//	wag conformance [flags]         run the conformance suite against an authorization server
//
// Every command takes -json for machine-readable output. Exit status: 0 OK,
// 1 the grant, server or check failed, 2 usage error.
package main

import (
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strings"
)

// version is set at build time with -ldflags "-X main.version=..."; for
// go install, it is the module version.
var version = "dev"

func init() {
	if bi, ok := debug.ReadBuildInfo(); ok && version == "dev" && strings.HasPrefix(bi.Main.Version, "v") {
		version = bi.Main.Version
	}
}

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "decode":
		return cmdDecode(rest, stdin, stdout, stderr)
	case "verify":
		return cmdVerify(rest, stdin, stdout, stderr)
	case "mint":
		return cmdMint(rest, stdout, stderr)
	case "mint-idjag":
		return cmdMintIDJAG(rest, stdout, stderr)
	case "redeem":
		return cmdRedeem(rest, stdin, stdout, stderr)
	case "check":
		return cmdCheck(rest, stdout, stderr)
	case "conformance":
		return cmdConformance(rest, stdout, stderr)
	case "version", "-version", "--version":
		fmt.Fprintln(stdout, version)
		return 0
	case "help", "-h", "-help", "--help":
		usage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "wag: unknown command %q\n", cmd)
		usage(stderr)
		return 2
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `wag: tools for Workload Authorization Grants (WAG)

  wag decode [token|-]          show header and claims, flag every rule the grant breaks
  wag verify [token|-]          verify the signature and claims against the real issuer
  wag mint [flags]              sign test grants (valid or deliberately broken)
  wag mint-idjag [flags]        sign a test ID-JAG as a mock identity provider
  wag redeem <token-endpoint>   send a jwt-bearer token request and show the response
  wag check <url>               lint authorization server / MCP protected resource metadata
  wag conformance [flags]       run the conformance suite against an authorization server

Run "wag <command> -h" for flags. Every command accepts -json.
`)
}
