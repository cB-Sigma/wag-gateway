//go:build unix

package config

import (
	"path/filepath"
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
