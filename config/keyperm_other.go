//go:build !unix

package config

import (
	"fmt"
	"os"
	"runtime"
)

const keyOpenFlags = os.O_RDONLY

// checkKeyAccess: on Windows, file modes don't describe access (use the
// file's ACL); elsewhere, only the owner may have access.
func checkKeyAccess(_ *os.File, fi os.FileInfo) error {
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("is accessible to group or others (mode %04o); chmod 600", fi.Mode().Perm())
	}
	return nil
}
