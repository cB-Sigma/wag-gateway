package config

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestReadPseudonymKey(t *testing.T) {
	dir := t.TempDir()
	good := "0123456789abcdefghijklmnopqrstuvwxyzABCD"
	write := func(name, content string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if k, err := readPseudonymKey(write("ok", good+"\r\n", 0o600)); err != nil || string(k) != good {
		t.Fatalf("%q %v", k, err)
	}
	for name, c := range map[string]struct {
		content string
		mode    os.FileMode
		want    string
	}{
		"short":       {good[:31], 0o600, "at least 32"},
		"spaces":      {strings.Repeat(" ", 40), 0o600, "at least 32"},
		"repeated":    {strings.Repeat("ab", 20), 0o600, "at least 32"},
		"placeholder": {"changeme-changeme-changeme-changeme", 0o600, "at least 32"},
		"too large":   {strings.Repeat(good, 2000), 0o600, "larger than 64 KiB"},
	} {
		if _, err := readPseudonymKey(write(name, c.content, c.mode)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v; want %q", name, err, c.want)
		}
	}
	// Only one trailing newline is removed: a raw key ending in CR or LF
	// keeps it.
	if k, err := readPseudonymKey(write("raw", good+"\r", 0o600)); err != nil || string(k) != good+"\r" {
		t.Errorf("raw key ending in CR: %q %v", k, err)
	}
	if _, err := readPseudonymKey(write("zeros", strings.Repeat("\x00", 32), 0o600)); err == nil {
		t.Error("all-zero key accepted")
	}
	if runtime.GOOS != "windows" { // modes don't describe access there
		for _, m := range []os.FileMode{0o644, 0o660, 0o604} {
			if _, err := readPseudonymKey(write(fmt.Sprintf("mode%o", m), good, m)); err == nil || !strings.Contains(err.Error(), "accessible to") {
				t.Errorf("mode %04o: %v", m, err)
			}
		}
	}
	if _, err := readPseudonymKey(dir); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Errorf("directory: %v", err)
	}
	if _, err := readPseudonymKey(filepath.Join(dir, "missing")); err == nil {
		t.Error("missing file accepted")
	}
	if k, err := readPseudonymKey(""); k != nil || err != nil {
		t.Errorf("unset: %q %v", k, err)
	}
}
