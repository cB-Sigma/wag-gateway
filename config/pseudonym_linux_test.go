//go:build linux

package config

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// A key whose group bits come from an access ACL (here granting another
// user read) is refused, though its mode looks like 0640.
func TestReadPseudonymKeyACL(t *testing.T) {
	p := filepath.Join(t.TempDir(), "k")
	if err := os.WriteFile(p, []byte("0123456789abcdefghijklmnopqrstuvwxyzABCD"), 0o600); err != nil {
		t.Fatal(err)
	}
	// POSIX ACL xattr: version 2, then {tag, perm, id} entries.
	acl := binary.LittleEndian.AppendUint32(nil, 2)
	for _, e := range []struct {
		tag, perm uint16
		id        uint32
	}{{0x01, 6, 0xffffffff}, {0x02, 4, 65534}, {0x04, 0, 0xffffffff}, {0x10, 4, 0xffffffff}, {0x20, 0, 0xffffffff}} {
		acl = binary.LittleEndian.AppendUint16(acl, e.tag)
		acl = binary.LittleEndian.AppendUint16(acl, e.perm)
		acl = binary.LittleEndian.AppendUint32(acl, e.id)
	}
	if err := unix.Setxattr(p, "system.posix_acl_access", acl, 0); err != nil {
		t.Skipf("this filesystem has no POSIX ACLs: %v", err)
	}
	fi, _ := os.Stat(p)
	if fi.Mode().Perm() != 0o640 {
		t.Fatalf("mode %04o", fi.Mode().Perm())
	}
	if _, err := readPseudonymKey(p); err == nil || !strings.Contains(err.Error(), "ACL") {
		t.Fatalf("ACL: %v", err)
	}
}
