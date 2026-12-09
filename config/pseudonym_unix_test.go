//go:build unix

package config

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// A FIFO as pseudonym_key_file is refused without blocking startup.
func TestReadPseudonymKeyFIFO(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip(err)
	}
	if _, err := readPseudonymKey(fifo); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("fifo: %v", err)
	}
}

// Group read is allowed only for a group this process is in, and never on a
// file with an access ACL (whose mask shows as the group bits).
func TestReadPseudonymKeyGroup(t *testing.T) {
	good := "0123456789abcdefghijklmnopqrstuvwxyzABCD"
	dir := t.TempDir()
	p := filepath.Join(dir, "k")
	if err := os.WriteFile(p, []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := readPseudonymKey(p); err != nil {
		t.Fatalf("own group: %v", err)
	}
	// Another group (possible as root only).
	other := 0
	groups, _ := os.Getgroups()
	for g := 1; g < 70000; g++ {
		if g != os.Getgid() && !slices.Contains(groups, g) {
			other = g
			break
		}
	}
	if err := os.Chown(p, -1, other); err == nil {
		if _, err := readPseudonymKey(p); err == nil || !strings.Contains(err.Error(), "not in") {
			t.Errorf("foreign group: %v", err)
		}
		_ = os.Chown(p, -1, os.Getgid())
	}
	// An access ACL naming another user.
	if setfacl, err := exec.LookPath("setfacl"); err == nil {
		if out, err := exec.Command(setfacl, "-m", "u:nobody:r", p).CombinedOutput(); err == nil {
			if _, err := readPseudonymKey(p); err == nil || !strings.Contains(err.Error(), "ACL") {
				t.Errorf("ACL: %v", err)
			}
		} else {
			t.Logf("setfacl: %s", out)
		}
	}
}
