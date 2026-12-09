package replay

import (
	"context"
	"errors"
	"time"

	"github.com/redis/go-redis/v9"
)

// Redis is a Cache shared by several gateway instances. It uses
// SET key 1 NX PXAT <until>, which is atomic on the server.
type Redis struct {
	client redis.UniversalClient
	prefix string
	now    func() time.Time
}

// NewRedis wraps a go-redis client. prefix defaults to "wag:jti:".
func NewRedis(client redis.UniversalClient, prefix string) *Redis {
	if prefix == "" {
		prefix = "wag:jti:"
	}
	return &Redis{client: client, prefix: prefix, now: time.Now}
}

// Claim implements Cache.
func (r *Redis) Claim(ctx context.Context, key string, until time.Time) (bool, error) {
	if !until.After(r.now()) {
		// Already expired: nothing to record, and the validator rejects
		// expired assertions before this point anyway.
		return false, errors.New("replay: deadline is in the past")
	}
	err := r.client.SetArgs(ctx, r.prefix+key, "1", redis.SetArgs{Mode: "NX", ExpireAt: until}).Err()
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, redis.Nil):
		return false, nil
	default:
		return false, err
	}
}

// Ping checks connectivity (readiness probes).
func (r *Redis) Ping(ctx context.Context) error { return r.client.Ping(ctx).Err() }
