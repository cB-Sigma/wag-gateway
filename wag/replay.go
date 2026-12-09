package wag

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"time"
)

// ReplayCache makes assertion identifiers single-use. Claim must be atomic:
// two concurrent calls for the same key must not both return fresh=true.
// The Validator treats any error as a refusal (fail closed).
//
// The module's replay package provides in-memory and Redis implementations.
type ReplayCache interface {
	// Claim records key until the given time and reports whether it was
	// not already recorded.
	Claim(ctx context.Context, key string, until time.Time) (fresh bool, err error)
}

// ReplayKey derives a fixed-length cache key from the agent's registration
// scope (issuer and pinned tenant) and a jti, so identifiers from different
// issuers never collide and untrusted jti values never reach the store
// verbatim. Each part is length-prefixed, so the encoding is unambiguous.
func ReplayKey(agent AgentKey, jti string) string {
	h := sha256.New()
	for _, part := range []string{agent.Issuer, agent.Tenant, jti} {
		h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(part))))
		h.Write([]byte(part))
	}
	return hex.EncodeToString(h.Sum(nil))
}
