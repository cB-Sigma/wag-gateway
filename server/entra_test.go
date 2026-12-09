package server

import (
	"fmt"
	"testing"
	"time"
)

func TestKeyedLimiterEviction(t *testing.T) {
	now := time.Unix(1000, 0)
	p := &keyedLimiter{maxKeys: 10, now: func() time.Time { return now }}
	// "hot" is throttled, then 9 other keys fill the map.
	if !p.allow("hot", 0.001, 1) || p.allow("hot", 0.001, 1) {
		t.Fatal("hot")
	}
	for i := range 9 {
		now = now.Add(time.Millisecond)
		p.allow(fmt.Sprint("k", i), 0.001, 1)
	}
	// Full: a new key evicts the least recently used tenth (one key here),
	// which is "hot"... unless it is still in use. Touch it first.
	now = now.Add(time.Millisecond)
	if p.allow("hot", 0.001, 1) {
		t.Fatal("hot was reset")
	}
	p.allow("new", 0.001, 1)
	if len(p.m) > 10 {
		t.Fatalf("%d keys", len(p.m))
	}
	if _, ok := p.m["hot"]; !ok {
		t.Fatal("a recently used, throttled key was evicted")
	}
	if p.allow("hot", 0.001, 1) {
		t.Fatal("the throttled key's limit restarted")
	}
	// Keys whose bucket has refilled are forgotten first, all at once.
	now = now.Add(time.Hour * 1000)
	p.allow("later", 0.001, 1)
	if len(p.m) != 1 {
		t.Fatalf("idle keys kept: %d", len(p.m))
	}
	// Off.
	for range 5 {
		if !p.allow("x", 0, 0) {
			t.Fatal("limit 0 refused")
		}
	}
}
