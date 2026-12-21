package api

import (
	"context"
	"sync"
	"time"

	"github.com/WayneNani/symbolon/server/internal/auth"
	"github.com/WayneNani/symbolon/server/internal/store"
)

// Refresh intervals of the challenge keys (spec/05 SV-2a): every instance reads the keys at most once a minute,
// and again after at least 5 seconds when a token names a key it does not know (another instance rotated).
const (
	keyRefresh     = time.Minute
	keyMissRefresh = 5 * time.Second
)

// challengeKeys caches the MAC keys of the stateless sign-in challenges (app.challenge_keys). The database stores a
// candidate key only when no key is younger than a day, so every instance uses the same keys.
type challengeKeys struct {
	mu      sync.Mutex
	read    func(ctx context.Context, candidate []byte) ([]store.ChallengeKey, error)
	keys    []auth.ChallengeKey // newest first
	fetched time.Time
}

// get returns the keys, read again when they are older than keyRefresh, or older than keyMissRefresh when miss is
// set.
func (c *challengeKeys) get(ctx context.Context, now time.Time, miss bool) ([]auth.ChallengeKey, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	age := now.Sub(c.fetched)
	if len(c.keys) > 0 && age < keyRefresh && (!miss || age < keyMissRefresh) {
		return c.keys, nil
	}
	stored, err := c.read(ctx, random(32))
	if err != nil {
		return nil, err
	}
	keys := make([]auth.ChallengeKey, len(stored))
	for i, k := range stored {
		keys[i] = auth.ChallengeKey{ID: uint64(k.ID), Key: k.Key} //nolint:gosec // G115: identity column, positive
	}
	c.keys, c.fetched = keys, now
	return keys, nil
}

// sealChallenge issues a stateless challenge of the current key.
func (s *server) sealChallenge(ctx context.Context, c auth.Challenge) ([]byte, auth.Challenge, error) {
	now := s.now()
	keys, err := s.keys.get(ctx, now, false)
	if err != nil {
		return nil, auth.Challenge{}, err
	}
	c.Issued = now
	return auth.SealChallenge(keys[0], c)
}

// openChallenge checks a stateless challenge token; a token that no cached key opens is tried once more after a
// refresh. Every refusal is errSignIn.
func (s *server) openChallenge(ctx context.Context, kind string, token []byte) (auth.Challenge, error) {
	now := s.now()
	for _, miss := range []bool{false, true} {
		keys, err := s.keys.get(ctx, now, miss)
		if err != nil {
			return auth.Challenge{}, err
		}
		if c, err := auth.OpenChallenge(keys, kind, token, now); err == nil {
			return c, nil
		}
	}
	return auth.Challenge{}, errSignIn
}

// useChallenge records an accepted challenge; a challenge used before is errSignIn (SV-2a: once).
func (s *server) useChallenge(ctx context.Context, c auth.Challenge) error {
	fresh, err := s.st.UseChallenge(ctx, c.Tag, c.Expires())
	if err != nil {
		return err
	}
	if !fresh {
		return errSignIn
	}
	return nil
}
