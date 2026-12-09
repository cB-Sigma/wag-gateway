//go:build unix && !linux

package config

import "os"

// hasACL: ACLs are read on Linux only; elsewhere (macOS, the BSDs) group
// read is refused, since an ACL could hide behind the group bits.
func hasACL(*os.File) bool { return true }
