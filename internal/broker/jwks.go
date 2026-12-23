package broker

import (
	"context"
	"fmt"
	gosync "sync"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/oidc"
)

// Limits and intervals of key sets (BR-20).
const (
	MaxKeySet       = oidc.MaxDocument
	KeySetRefresh   = time.Hour
	KeySetMinRetry  = 60 * time.Second
	KeySetMaxAge    = 24 * time.Hour
	KeySetFetchTime = 10 * time.Second
)

// KeySet is a validated JWK set: the usable keys by kid (core/oidc, OI-254).
type KeySet = oidc.KeySet

// ParseKeySet parses a JWK set with the rules of BR-20, which are those of core/oidc (oidc.ParseKeySet, spec/24
// IP-10): a strict JSON object with only "keys", at most 32 keys; keys of other types, curves, uses or algorithms
// and keys without kid are skipped; a malformed RSA or EC key, one with members of a private key, an alg that
// contradicts the key type, a duplicate kid or a set without a usable key is ErrKeySet with the reason of core/oidc.
func ParseKeySet(b []byte) (*KeySet, error) {
	s, err := oidc.ParseKeySet(b)
	if err != nil {
		return nil, fromOIDC(ErrKeySet, err)
	}
	return s, nil
}

// FetchFunc fetches the key set of an issuer's jwks_url (BR-20).
type FetchFunc func(ctx context.Context, iss *Issuer) ([]byte, error)

// KeySets is the KeyLookup of the broker: pinned sets as they are, fetched sets cached per issuer, refreshed every
// KeySetRefresh and on an unknown kid at most once per KeySetMinRetry, usable for KeySetMaxAge after the last
// successful fetch. Issuers do not wait for each other, and a key of a fresh set does not wait for a fetch. It is safe
// for concurrent use.
type KeySets struct {
	Fetch FetchFunc
	Now   func() time.Time
	// OnError receives fetch failures (issuer name and error) for the log; nil means none.
	OnError func(issuer string, err error)

	mu   gosync.Mutex // guards sets and the set and at of every entry; never held during a fetch
	sets map[string]*fetched
}

type fetched struct {
	set      *KeySet
	at       time.Time     // last successful fetch
	fetching chan struct{} // held during a fetch and while deciding on one; guards tried
	tried    time.Time     // last attempt
}

// Key implements KeyLookup.
func (k *KeySets) Key(ctx context.Context, iss *Issuer, kid string) (*crypto.JWKKey, error) {
	if iss.Pinned != nil {
		return lookup(iss.Pinned, kid)
	}
	f := k.entry(iss)
	if set, at := k.current(f); set != nil && k.Now().Sub(at) < KeySetRefresh {
		if key, ok := set.Key(kid); ok {
			return key, nil
		}
	}
	select {
	case f.fetching <- struct{}{}:
	case <-ctx.Done():
		return nil, fmt.Errorf("%w: key set of issuer %s: %w", ErrUnavailable, iss.Name, ctx.Err())
	}
	defer func() { <-f.fetching }()
	now := k.Now()
	set, at := k.current(f)
	if now.Sub(at) >= KeySetRefresh {
		k.refresh(ctx, iss, f, now)
		set, at = k.current(f)
	}
	if set != nil {
		if _, ok := set.Key(kid); !ok {
			k.refresh(ctx, iss, f, now)
			set, at = k.current(f)
		}
	}
	if set == nil {
		return nil, fmt.Errorf("%w: no key set for issuer %s", ErrUnavailable, iss.Name)
	}
	if now.Sub(at) >= KeySetMaxAge {
		return nil, fmt.Errorf("%w: key set of issuer %s is stale", ErrUnavailable, iss.Name)
	}
	return lookup(set, kid)
}

// entry returns the cache entry of an issuer.
func (k *KeySets) entry(iss *Issuer) *fetched {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.sets == nil {
		k.sets = map[string]*fetched{}
	}
	f := k.sets[iss.cacheKey()]
	if f == nil {
		f = &fetched{fetching: make(chan struct{}, 1)}
		k.sets[iss.cacheKey()] = f
	}
	return f
}

// current returns the set of an entry (nil before the first successful fetch) and when it was fetched.
func (k *KeySets) current(f *fetched) (*KeySet, time.Time) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return f.set, f.at
}

// refresh fetches the set unless the last attempt is younger than KeySetMinRetry; a failure keeps the old set. The
// fetch serves every request of the issuer, so it does not end with the one that started it.
func (k *KeySets) refresh(ctx context.Context, iss *Issuer, f *fetched, now time.Time) {
	if now.Sub(f.tried) < KeySetMinRetry {
		return
	}
	f.tried = now
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), KeySetFetchTime)
	defer cancel()
	b, err := k.Fetch(ctx, iss)
	if err == nil {
		var s *KeySet
		s, err = ParseKeySet(b)
		if err == nil {
			k.mu.Lock()
			defer k.mu.Unlock()
			f.set, f.at = s, now
			return
		}
	}
	if k.OnError != nil {
		k.OnError(iss.Name, err)
	}
}

func lookup(s *KeySet, kid string) (*crypto.JWKKey, error) {
	key, ok := s.Key(kid)
	if !ok {
		return nil, reject("unknown kid")
	}
	return key, nil
}
