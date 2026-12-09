package e2e

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// e2ePseudonymKey keys email link ids in every configuration of these tests
// (pseudonym_key_file: ${WAG_E2E_PSEUDONYM_KEY}).
const e2ePseudonymKey = "e2e-pseudonym-key-0123456789abcdef0123456789"

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "wag-e2e")
	if err != nil {
		panic(err)
	}
	p := filepath.Join(dir, "pseudonym.key")
	if err := os.WriteFile(p, []byte(e2ePseudonymKey+"\n"), 0o600); err != nil {
		panic(err)
	}
	os.Setenv("WAG_E2E_PSEUDONYM_KEY", p)
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// emailLinkID is the id the gateway records for an email link with the
// test key: HMAC-SHA256 over the identity provider and the lower-cased
// address.
func emailLinkID(idp, email string) string {
	mac := hmac.New(sha256.New, []byte(e2ePseudonymKey))
	mac.Write([]byte(idp + "\x00" + strings.ToLower(email)))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
