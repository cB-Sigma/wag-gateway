package wag_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/cB-Sigma/wag-gateway/wag"
	"github.com/cB-Sigma/wag-gateway/wag/keys"
)

// TestEveryAlgorithmVerifies signs a grant with each supported algorithm
// (go-jose as an independent signer) and checks the standard-library
// verification accepts it: ES512 with P-521's 66-byte coordinates, RS256,
// PS256 (salt = hash length), ES384.
func TestEveryAlgorithmVerifies(t *testing.T) {
	p521, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	cases := []struct {
		alg jose.SignatureAlgorithm
		key crypto.Signer
	}{{jose.ES512, p521}, {jose.ES384, p384}, {jose.RS256, rsaKey}, {jose.PS256, rsaKey}}
	const iss, aud = "https://wip.example.com", "https://as.example.com"
	for _, c := range cases {
		t.Run(string(c.alg), func(t *testing.T) {
			kid := "k-" + string(c.alg)
			set, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: c.key.Public(), KeyID: kid, Algorithm: string(c.alg), Use: "sig"}}})
			src, err := keys.NewStatic(set)
			if err != nil {
				t.Fatal(err)
			}
			v, err := wag.New([]wag.Registration{{Name: "acme", Issuer: iss, Keys: src, Algorithms: []string{string(c.alg)}}},
				wag.Options{Audiences: []string{aud}, DisableReplay: true})
			if err != nil {
				t.Fatal(err)
			}
			signer, err := jose.NewSigner(jose.SigningKey{Algorithm: c.alg, Key: c.key},
				(&jose.SignerOptions{}).WithType("oauth-wag+jwt").WithHeader("kid", kid))
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			payload, _ := json.Marshal(map[string]any{"iss": iss, "sub": "agent/1", "aud": aud, "jti": "j-" + string(c.alg),
				"iat": now.Unix(), "exp": now.Add(30 * time.Second).Unix()})
			obj, err := signer.Sign(payload)
			if err != nil {
				t.Fatal(err)
			}
			tok, _ := obj.CompactSerialize()
			if _, err := v.Validate(context.Background(), tok); err != nil {
				t.Fatalf("%s grant refused: %v", c.alg, err)
			}
			// A flipped bit in the signature is refused.
			b := []byte(tok)
			b[len(b)-3] ^= 1
			if _, err := v.Validate(context.Background(), string(b)); err == nil {
				t.Fatalf("%s: tampered signature accepted", c.alg)
			}
		})
	}
}
