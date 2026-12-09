// Package replay provides single-use caches for assertion identifiers (jti).
//
// A Cache records a key until a deadline and reports whether the key was seen
// before. Implementations must be atomic: two concurrent Claim calls for the
// same key must not both report fresh. Any error must be treated by callers as
// a refusal (fail closed).
package replay

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync"
	"time"
)

// ErrFull is returned by Memory when its capacity is exhausted.
var ErrFull = errors.New("replay: cache is full")

// Cache is a single-use store.
type Cache interface {
	// Claim records key until the given time. It returns fresh=true if the
	// key was not already recorded (and is now), false if it was.
	Claim(ctx context.Context, key string, until time.Time) (fresh bool, err error)
}

// Key derives a fixed-length cache key from a namespace (e.g. the issuer
// registration) and a jti, so that identifiers from different issuers never
// collide and untrusted jti values never reach the store verbatim.
func Key(namespace, jti string) string {
	h := sha256.New()
	h.Write([]byte(namespace))
	h.Write([]byte{0})
	h.Write([]byte(jti))
	return hex.EncodeToString(h.Sum(nil))
}

// DefaultMemoryCapacity bounds a Memory cache.
const DefaultMemoryCapacity = 1_000_000

// Memory is an in-process Cache. It is only correct for a single gateway
// instance; run several instances against Redis instead.
type Memory struct {
	mu        sync.Mutex
	entries   map[string]time.Time
	capacity  int
	now       func() time.Time
	lastSweep time.Time
}

// NewMemory returns a Memory cache holding at most capacity live entries
// (DefaultMemoryCapacity if capacity <= 0).
func NewMemory(capacity int) *Memory {
	if capacity <= 0 {
		capacity = DefaultMemoryCapacity
	}
	return &Memory{entries: make(map[string]time.Time), capacity: capacity, now: time.Now}
}

// SetClock overrides the clock (tests).
func (m *Memory) SetClock(now func() time.Time) { m.now = now }

// Claim implements Cache.
func (m *Memory) Claim(_ context.Context, key string, until time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	if exp, ok := m.entries[key]; ok && now.Before(exp) {
		return false, nil
	}
	if len(m.entries) >= m.capacity || now.Sub(m.lastSweep) > time.Minute {
		m.sweep(now)
	}
	if len(m.entries) >= m.capacity {
		return false, ErrFull
	}
	m.entries[key] = until
	return true, nil
}

func (m *Memory) sweep(now time.Time) {
	for k, exp := range m.entries {
		if !now.Before(exp) {
			delete(m.entries, k)
		}
	}
	m.lastSweep = now
}

// Len returns the number of entries, including expired ones not yet swept.
func (m *Memory) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.entries)
}
