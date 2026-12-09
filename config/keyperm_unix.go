//go:build unix

package config

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"syscall"
)

const keyOpenFlags = os.O_RDONLY | syscall.O_NONBLOCK

// checkKeyAccess allows the owner, and the file's group read-only only when
// this process is in that group (a Kubernetes fsGroup secret mount) and the
// file has no access ACL (whose mask would show as the group bits).
func checkKeyAccess(f *os.File, fi os.FileInfo) error {
	perm := fi.Mode().Perm()
	if perm&0o027 != 0 {
		return fmt.Errorf("is accessible to others or writable by its group (mode %04o); chmod 600, or for a Kubernetes Secret use fsGroup and defaultMode: 0440", perm)
	}
	if perm&0o040 == 0 {
		return nil
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("is readable by its group, which can't be checked here; chmod 600")
	}
	gid := int(st.Gid)
	groups, _ := os.Getgroups()
	if gid != os.Getegid() && !slices.Contains(groups, gid) {
		return fmt.Errorf("is readable by group %d, which this process is not in; chmod 600", gid)
	}
	if hasACL(f) {
		return errors.New("is readable by its group, and may have an access ACL (or ACLs can't be checked on this system), so its group bits don't show who can read it; chmod 600")
	}
	return nil
}
