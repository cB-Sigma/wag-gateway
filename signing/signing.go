// Package signing holds the gateway's own signing keys. They sign RFC 9068
// access tokens, Vault login JWTs and re-signed upstream assertions, and are
// published as the gateway's JWK Set. The raw WAG is never re-used.
package signing

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"

	jose "github.com/go-jose/go-jose/v4"
)

// Key is one signing key.
type Key struct {
	KID    string
	Alg    jose.SignatureAlgorithm
	signer crypto.Signer
}

// Keyset is the active key plus keys still published for verification
// during rotation.
type Keyset struct {
	active    *Key
	published []*Key
}

// Generate returns a keyset with one fresh in-memory key (ES256 or EdDSA).
// Tokens signed with it become unverifiable when the process exits; use it
// only for development.
func Generate(alg string) (*Keyset, error) {
	var s crypto.Signer
	var err error
	switch alg {
	case "", "ES256":
		s, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "EdDSA":
		_, s, err = ed25519.GenerateKey(rand.Reader)
	default:
		return nil, fmt.Errorf("signing: unsupported algorithm %q", alg)
	}
	if err != nil {
		return nil, err
	}
	k, err := newKey(s)
	if err != nil {
		return nil, err
	}
	return &Keyset{active: k, published: []*Key{k}}, nil
}

// Load reads PEM private keys (PKCS#8, or SEC 1 "EC PRIVATE KEY"). The first
// file is the active key; the rest are published only.
func Load(activeFile string, publishedFiles ...string) (*Keyset, error) {
	ks := &Keyset{}
	for i, f := range append([]string{activeFile}, publishedFiles...) {
		k, err := loadFile(f)
		if err != nil {
			return nil, err
		}
		if i == 0 {
			ks.active = k
		}
		for _, p := range ks.published {
			if p.KID == k.KID {
				return nil, fmt.Errorf("signing: %s duplicates another key", f)
			}
		}
		ks.published = append(ks.published, k)
	}
	return ks, nil
}

func loadFile(path string) (*Key, error) {
	b, err := os.ReadFile(path) //nolint:gosec // path comes from administrator config
	if err != nil {
		return nil, fmt.Errorf("signing: %w", err)
	}
	return ParsePEM(b)
}

// ParsePEM parses one PEM private key.
func ParsePEM(b []byte) (*Key, error) {
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, errors.New("signing: no PEM block")
	}
	var priv any
	var err error
	switch block.Type {
	case "PRIVATE KEY":
		priv, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		priv, err = x509.ParseECPrivateKey(block.Bytes)
	default:
		return nil, fmt.Errorf("signing: unsupported PEM type %q", block.Type)
	}
	if err != nil {
		return nil, fmt.Errorf("signing: %w", err)
	}
	s, ok := priv.(crypto.Signer)
	if !ok {
		return nil, errors.New("signing: not a signing key")
	}
	return newKey(s)
}

func newKey(s crypto.Signer) (*Key, error) {
	var alg jose.SignatureAlgorithm
	switch k := s.(type) {
	case *ecdsa.PrivateKey:
		if k.Curve != elliptic.P256() {
			return nil, errors.New("signing: only P-256 EC keys are supported")
		}
		alg = jose.ES256
	case ed25519.PrivateKey:
		alg = jose.EdDSA
	default:
		return nil, errors.New("signing: only P-256 ECDSA and Ed25519 keys are supported")
	}
	jwk := jose.JSONWebKey{Key: s.Public()}
	tp, err := jwk.Thumbprint(crypto.SHA256)
	if err != nil {
		return nil, err
	}
	return &Key{KID: b64(tp), Alg: alg, signer: s}, nil
}

// Active returns the active key's kid and algorithm.
func (ks *Keyset) Active() (kid string, alg jose.SignatureAlgorithm) {
	return ks.active.KID, ks.active.Alg
}

// JWKS returns the published public keys as a JWK Set.
func (ks *Keyset) JWKS() []byte {
	set := jose.JSONWebKeySet{}
	for _, k := range ks.published {
		set.Keys = append(set.Keys, jose.JSONWebKey{Key: k.signer.Public(), KeyID: k.KID, Algorithm: string(k.Alg), Use: "sig"})
	}
	b, _ := json.Marshal(set)
	return b
}

// PublicKeys returns the published keys for local verification.
func (ks *Keyset) PublicKeys() []jose.JSONWebKey {
	var out []jose.JSONWebKey
	for _, k := range ks.published {
		out = append(out, jose.JSONWebKey{Key: k.signer.Public(), KeyID: k.KID, Algorithm: string(k.Alg), Use: "sig"})
	}
	return out
}

// Sign signs claims as a compact JWS with the active key and the given typ.
func (ks *Keyset) Sign(typ string, claims any) (string, error) {
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	opts := (&jose.SignerOptions{}).WithType(jose.ContentType(typ)).WithHeader(jose.HeaderKey("kid"), ks.active.KID)
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: ks.active.Alg, Key: ks.active.signer}, opts)
	if err != nil {
		return "", err
	}
	obj, err := s.Sign(payload)
	if err != nil {
		return "", err
	}
	return obj.CompactSerialize()
}

// GeneratePEM creates a new private key in PKCS#8 PEM (for `wag-gateway keygen`).
func GeneratePEM(alg string) ([]byte, error) {
	var priv any
	var err error
	switch alg {
	case "", "ES256":
		priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "EdDSA":
		_, priv, err = ed25519.GenerateKey(rand.Reader)
	default:
		return nil, fmt.Errorf("signing: unsupported algorithm %q", alg)
	}
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}
