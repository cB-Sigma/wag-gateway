//go:build linux

package config

import (
	"os"

	"golang.org/x/sys/unix"
)

// hasACL reports whether the file has a POSIX access ACL.
func hasACL(f *os.File) bool {
	_, err := unix.Fgetxattr(int(f.Fd()), "system.posix_acl_access", nil)
	return err == nil
}
