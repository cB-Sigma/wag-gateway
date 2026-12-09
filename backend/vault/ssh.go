package vault

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/cB-Sigma/wag-gateway/sshcert"
)

// Sign implements sshcert.Signer: it calls <mount>/sign/<role> with the
// gateway's own Vault token.
func (b *Backend) Sign(ctx context.Context, req *sshcert.SignRequest) (*sshcert.Certificate, error) {
	if b.cfg.Mode != ModeSSH {
		return nil, errors.New("vault: backend is not in ssh mode")
	}
	ttl := req.TTL
	if ttl <= 0 || ttl > b.cfg.SSH.MaxTTL {
		ttl = b.cfg.SSH.MaxTTL
	}
	body := map[string]any{
		"public_key":       req.PublicKey,
		"valid_principals": strings.Join(req.Principals, ","),
		"ttl":              strconv.FormatInt(int64(ttl/time.Second), 10) + "s",
		"cert_type":        "user",
		"key_id":           req.KeyID,
	}
	s, err := b.withSelf(ctx, func(tok string) (*secret, error) {
		return b.c.post(ctx, b.cfg.SSH.Mount+"/sign/"+b.cfg.SSH.Role, tok, body)
	})
	if err != nil {
		return nil, err
	}
	signed, _ := s.Data["signed_key"].(string)
	if signed == "" {
		return nil, errors.New("vault: ssh sign returned no certificate")
	}
	serial, _ := s.Data["serial_number"].(string)
	return &sshcert.Certificate{Certificate: strings.TrimSpace(signed), Serial: serial}, nil
}

// MaxTTL implements sshcert.Signer.
func (b *Backend) MaxTTL() time.Duration { return b.cfg.SSH.MaxTTL }
