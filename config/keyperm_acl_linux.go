//go:build linux

package config

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// hasACL reports whether the file may have a POSIX access ACL: only "no
// such attribute" or "not supported" count as none, so an unexpected error
// refuses group read rather than allowing it.
func hasACL(f *os.File) bool {
	_, err := unix.Fgetxattr(int(f.Fd()), "system.posix_acl_access", nil)
	return !errors.Is(err, unix.ENODATA) && !errors.Is(err, unix.EOPNOTSUPP)
}
