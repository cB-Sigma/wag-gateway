// Command wag-gateway is a self-hosted OAuth authorization server that accepts
// Workload Authorization Grants (WAG) and exchanges them for tokens from a
// pluggable backend.
package main

import (
	"fmt"
	"os"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	if len(os.Args) > 1 && os.Args[1] == "version" {
		fmt.Println(version)
		return
	}
	fmt.Fprintln(os.Stderr, "wag-gateway: not implemented yet")
	os.Exit(1)
}
