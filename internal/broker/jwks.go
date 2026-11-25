package broker

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	gosync "sync"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
)

// Limits and intervals of key sets (BR-20).
const (
	MaxKeySet       = 64 << 10
	maxKeys         = 32
	KeySetRefresh   = time.Hour
	KeySetMinRetry  = 60 * time.Second
	KeySetMaxAge    = 24 * time.Hour
	KeySetFetchTime = 10 * time.Second
)

// KeySet is a validated JWK set: the usable keys by kid.
type KeySet struct {
	keys map[string]*crypto.JWKKey
}

// Len returns the number of usable keys.
func (s *KeySet) Len() int { return len(s.keys) }

// ParseKeySet parses a JWK set with the rules of BR-20: a strict JSON object with only "keys", at most 32 keys;
// keys of other types, curves, uses or algorithms and keys without kid are skipped; a malformed RSA or EC key, an
// alg that contradicts the key type, a duplicate kid or a set without a usable key is ErrKeySet.
func ParseKeySet(b []byte) (*KeySet, error) {
	if len(b) > MaxKeySet {
		return nil, fmt.Errorf("%w: too large", ErrKeySet)
	}
	top, err := decodeObject(b)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeySet, err)
	}
	if len(top) != 1 {
		return nil, fmt.Errorf("%w: members other than keys", ErrKeySet)
	}
	var list []json.RawMessage
	if json.Unmarshal(top["keys"], &list) != nil {
		return nil, fmt.Errorf("%w: keys", ErrKeySet)
	}
	if len(list) > maxKeys {
		return nil, fmt.Errorf("%w: more than %d keys", ErrKeySet, maxKeys)
	}
	s := &KeySet{keys: map[string]*crypto.JWKKey{}}
	kids := map[string]bool{}
	for _, raw := range list {
		if err := s.add(raw, kids); err != nil {
			return nil, err
		}
	}
	if len(s.keys) == 0 {
		return nil, fmt.Errorf("%w: no usable key", ErrKeySet)
	}
	return s, nil
}

// add parses one key into the set; it returns nil for a key that is skipped.
func (s *KeySet) add(raw json.RawMessage, kids map[string]bool) error {
	m, err := decodeObject(raw)
	if err != nil {
		return fmt.Errorf("%w: key is not an object", ErrKeySet)
	}
	kid, ok := jsonString(m["kid"])
	if !ok {
		return nil
	}
	if kids[kid] {
		return fmt.Errorf("%w: duplicate kid", ErrKeySet)
	}
	kids[kid] = true
	if !usable(m) {
		return nil
	}
	k, err := parseJWK(m)
	if err != nil {
		return err
	}
	if k == nil {
		return nil
	}
	s.keys[kid] = k
	return nil
}

// usable reports whether a key is meant for signatures (use absent or "sig") with an alg that is absent or one of
// BR-16's, and has a non-empty kid of at most 256 bytes.
func usable(m map[string]json.RawMessage) bool {
	kid, _ := jsonString(m["kid"])
	if kid == "" {
		return false
	}
	if len(kid) > maxKid {
		return false
	}
	if use, present := m["use"]; present {
		if u, _ := jsonString(use); u != "sig" {
			return false
		}
	}
	if a, present := m["alg"]; present {
		alg, _ := jsonString(a)
		return contains([]string{crypto.JWSAlgRS256, crypto.JWSAlgES256}, alg)
	}
	return true
}

// parseJWK builds the key of a usable JWK; nil, nil for a type or curve that is skipped.
func parseJWK(m map[string]json.RawMessage) (*crypto.JWKKey, error) {
	kty, _ := jsonString(m["kty"])
	var k *crypto.JWKKey
	var err error
	switch kty {
	case "RSA":
		k, err = rsaJWK(m)
	case "EC":
		crv, _ := jsonString(m["crv"])
		if crv != "P-256" {
			return nil, nil
		}
		k, err = ecJWK(m)
	default:
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if a, present := m["alg"]; present {
		if alg, _ := jsonString(a); alg != k.Alg() {
			return nil, fmt.Errorf("%w: alg contradicts the key type", ErrKeySet)
		}
	}
	return k, nil
}

func rsaJWK(m map[string]json.RawMessage) (*crypto.JWKKey, error) {
	n, err := member(m, "n")
	if err != nil {
		return nil, err
	}
	e, err := member(m, "e")
	if err != nil {
		return nil, err
	}
	k, err := crypto.ParseJWKRSA(n, e)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeySet, err)
	}
	return k, nil
}

func ecJWK(m map[string]json.RawMessage) (*crypto.JWKKey, error) {
	x, err := member(m, "x")
	if err != nil {
		return nil, err
	}
	y, err := member(m, "y")
	if err != nil {
		return nil, err
	}
	k, err := crypto.ParseJWKP256(x, y)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeySet, err)
	}
	return k, nil
}

// member decodes a base64url member of a JWK strictly.
func member(m map[string]json.RawMessage, name string) ([]byte, error) {
	s, _ := jsonString(m[name]) // absent or not a string: "", which is not in the alphabet
	if !inAlphabet(s, b64urlAlphabet) {
		return nil, fmt.Errorf("%w: member %s", ErrKeySet, name)
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("%w: member %s", ErrKeySet, name)
	}
	return b, nil
}

// FetchFunc fetches the key set of an issuer's jwks_url (BR-20).
type FetchFunc func(ctx context.Context, iss *Issuer) ([]byte, error)

// KeySets is the KeyLookup of the broker: pinned sets as they are, fetched sets cached per issuer, refreshed every
// KeySetRefresh and on an unknown kid at most once per KeySetMinRetry, usable for KeySetMaxAge after the last
// successful fetch. It is safe for concurrent use.
type KeySets struct {
	Fetch FetchFunc
	Now   func() time.Time
	// OnError receives fetch failures (issuer name and error) for the log; nil means none.
	OnError func(issuer string, err error)

	mu   gosync.Mutex
	sets map[string]*fetched
}

type fetched struct {
	set   *KeySet
	at    time.Time // last successful fetch
	tried time.Time // last attempt
}

// Key implements KeyLookup.
func (k *KeySets) Key(ctx context.Context, iss *Issuer, kid string) (*crypto.JWKKey, error) {
	if iss.Pinned != nil {
		return lookup(iss.Pinned, kid)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.sets == nil {
		k.sets = map[string]*fetched{}
	}
	f := k.sets[iss.cacheKey()]
	if f == nil {
		f = &fetched{}
		k.sets[iss.cacheKey()] = f
	}
	now := k.Now()
	if now.Sub(f.at) >= KeySetRefresh {
		k.refresh(ctx, iss, f, now)
	}
	if f.set != nil {
		if _, ok := f.set.keys[kid]; !ok {
			k.refresh(ctx, iss, f, now)
		}
	}
	if f.set == nil {
		return nil, fmt.Errorf("%w: no key set for issuer %s", ErrUnavailable, iss.Name)
	}
	if now.Sub(f.at) >= KeySetMaxAge {
		return nil, fmt.Errorf("%w: key set of issuer %s is stale", ErrUnavailable, iss.Name)
	}
	return lookup(f.set, kid)
}

// refresh fetches the set unless the last attempt is younger than KeySetMinRetry; a failure keeps the old set.
func (k *KeySets) refresh(ctx context.Context, iss *Issuer, f *fetched, now time.Time) {
	if now.Sub(f.tried) < KeySetMinRetry {
		return
	}
	f.tried = now
	ctx, cancel := context.WithTimeout(ctx, KeySetFetchTime)
	defer cancel()
	b, err := k.Fetch(ctx, iss)
	if err == nil {
		var s *KeySet
		s, err = ParseKeySet(b)
		if err == nil {
			f.set, f.at = s, now
			return
		}
	}
	if k.OnError != nil {
		k.OnError(iss.Name, err)
	}
}

func lookup(s *KeySet, kid string) (*crypto.JWKKey, error) {
	key, ok := s.keys[kid]
	if !ok {
		return nil, reject("unknown kid")
	}
	return key, nil
}
