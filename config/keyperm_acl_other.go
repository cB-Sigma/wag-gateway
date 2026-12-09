//go:build unix && !linux

package config

import "os"

// hasACL: access ACLs are checked on Linux only.
func hasACL(*os.File) bool { return false }
