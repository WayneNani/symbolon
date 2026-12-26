package broker

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func keySetJSON(keys ...any) []byte {
	b, _ := json.Marshal(map[string]any{"keys": keys})
	return b
}

func TestParseKeySet(t *testing.T) {
	testKeys()
	s, err := ParseKeySet(jwks())
	ok(t, err)
	if s.Len() != 2 {
		t.Fatal(s.Len())
	}
	r := rsaJWKJSON("r1", rsaKey)
	with := func(base map[string]any, k string, v any) map[string]any {
		m := map[string]any{}
		for a, b := range base {
			m[a] = b
		}
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
		return m
	}
	// Skipped keys: the set keeps only the RSA key.
	for name, other := range map[string]any{
		"encryption key": with(ecJWKJSON("e1", ecKey), "use", "enc"),
		"use number":     with(ecJWKJSON("e1", ecKey), "use", 1),
		"no kid":         with(ecJWKJSON("e1", ecKey), "kid", nil),
		"kid number":     with(ecJWKJSON("e1", ecKey), "kid", 7),
		"empty kid":      with(ecJWKJSON("e1", ecKey), "kid", ""),
		"long kid":       with(ecJWKJSON("e1", ecKey), "kid", strings.Repeat("k", maxKid+1)),
		"other alg":      with(ecJWKJSON("e1", ecKey), "alg", "ES384"),
		"alg number":     with(ecJWKJSON("e1", ecKey), "alg", 1),
		"P-384":          with(ecJWKJSON("e1", ecKey), "crv", "P-384"),
		"OKP":            map[string]any{"kty": "OKP", "kid": "o1", "crv": "Ed25519", "x": "AA"},
		"no kty":         map[string]any{"kid": "o2"},
	} {
		s, err := ParseKeySet(keySetJSON(r, other))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if s.Len() != 1 {
			t.Fatalf("%s: %d keys", name, s.Len())
		}
	}
	many := make([]any, maxKeys+1)
	for i := range many {
		many[i] = with(r, "kid", strings.Repeat("k", i+1))
	}
	// Rejected sets.
	for name, b := range map[string][]byte{
		"duplicate kid":      keySetJSON(r, r),
		"duplicate skipped":  keySetJSON(r, with(ecJWKJSON("r1", ecKey), "use", "enc")),
		"bad modulus":        keySetJSON(with(r, "n", "AA")),
		"exponent 3":         keySetJSON(with(r, "e", "Aw")),
		"n not base64url":    keySetJSON(with(r, "n", "a+b")),
		"n padded":           keySetJSON(with(r, "n", r["n"].(string)+"=")),
		"n trailing bits":    keySetJSON(with(r, "n", trailingBits(r["n"].(string)))),
		"no n":               keySetJSON(with(r, "n", nil)),
		"no e":               keySetJSON(with(r, "e", nil)),
		"EC off the curve":   keySetJSON(with(ecJWKJSON("e1", ecKey), "y", b64(make([]byte, 32)))),
		"EC no x":            keySetJSON(with(ecJWKJSON("e1", ecKey), "x", nil)),
		"EC no y":            keySetJSON(with(ecJWKJSON("e1", ecKey), "y", nil)),
		"alg against kty":    keySetJSON(with(r, "alg", "ES256")),
		"no usable key":      keySetJSON(with(r, "use", "enc")),
		"empty":              keySetJSON(),
		"too many keys":      keySetJSON(many...),
		"extra member":       []byte(`{"keys":[],"x":1}`),
		"keys not a list":    []byte(`{"keys":{}}`),
		"key not an object":  []byte(`{"keys":[1]}`),
		"not JSON":           []byte(`{`),
		"duplicate member":   []byte(`{"keys":[],"keys":[]}`),
		"too large":          make([]byte, MaxKeySet+1),
		"deep":               []byte(`{"keys":[` + strings.Repeat("[", 20) + strings.Repeat("]", 20) + `]}`),
		"no keys member":     []byte(`{"x":[]}`),
		"trailing":           append(jwks(), ' ', '1'),
		"keys member null":   []byte(`{"keys":null}`),
		"key object invalid": []byte(`{"keys":[{"kid":"a","kid":"b"}]}`),
	} {
		_, err := ParseKeySet(b)
		if !errors.Is(err, ErrKeySet) {
			t.Errorf("%s: %v", name, err)
		}
		if err == nil || err.Error() != keySetErrors[name] {
			t.Errorf("%s: %v, want %s", name, err, keySetErrors[name])
		}
	}
}

// keySetErrors are the exact errors of the rejected sets of TestParseKeySet.
var keySetErrors = map[string]string{
	"EC no x":            "broker: invalid key set: member x",
	"EC no y":            "broker: invalid key set: member y",
	"EC off the curve":   "broker: invalid key set: EC key",
	"alg against kty":    "broker: invalid key set: alg contradicts the key type",
	"bad modulus":        "broker: invalid key set: RSA key",
	"deep":               "broker: invalid key set: not a JSON object",
	"duplicate kid":      "broker: invalid key set: duplicate kid",
	"duplicate member":   "broker: invalid key set: not a JSON object",
	"duplicate skipped":  "broker: invalid key set: duplicate kid",
	"empty":              "broker: invalid key set: no usable key",
	"exponent 3":         "broker: invalid key set: RSA key",
	"extra member":       "broker: invalid key set: members other than keys",
	"key not an object":  "broker: invalid key set: key not an object",
	"key object invalid": "broker: invalid key set: not a JSON object",
	"keys member null":   "broker: invalid key set: no usable key",
	"keys not a list":    "broker: invalid key set: keys",
	"n not base64url":    "broker: invalid key set: member n",
	"n padded":           "broker: invalid key set: member n",
	"n trailing bits":    "broker: invalid key set: member n",
	"no e":               "broker: invalid key set: member e",
	"no keys member":     "broker: invalid key set: keys",
	"no n":               "broker: invalid key set: member n",
	"no usable key":      "broker: invalid key set: no usable key",
	"not JSON":           "broker: invalid key set: not a JSON object",
	"too large":          "broker: invalid key set: too large",
	"too many keys":      "broker: invalid key set: too many keys",
	"trailing":           "broker: invalid key set: not a JSON object",
}

// TestKeySetRefreshLimit: fetched sets are refreshed hourly and on an unknown kid at most once per minute, used
// for a day after the last good fetch, and a failed fetch keeps the old set (BR-20, B14).
func TestKeySetRefreshLimit(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(t0, 0)
	f := &fetcher{body: jwks2()}
	var logged []string
	k := &KeySets{Fetch: f.fetch, Now: func() time.Time { return now }, OnError: func(i string, _ error) {
		logged = append(logged, i)
	}}
	p, err := ParsePolicy([]byte(policyJSON(nil)))
	ok(t, err)
	fj := p.Issuers[1]
	if _, err := k.Key(ctx, fj, "f1"); err != nil {
		t.Fatal(err)
	}
	if f.n != 1 {
		t.Fatal(f.n)
	}
	// A flood of unknown kids costs one fetch per minute.
	for i := 0; i < 50; i++ {
		if _, err := k.Key(ctx, fj, "nope"); !errors.Is(err, ErrToken) {
			t.Fatal(err)
		}
	}
	if f.n != 1 {
		t.Fatalf("fetches after a kid flood: %d", f.n)
	}
	now = now.Add(KeySetMinRetry - time.Second)
	_, _ = k.Key(ctx, fj, "nope")
	if f.n != 1 {
		t.Fatal(f.n)
	}
	now = now.Add(time.Second)
	for i := 0; i < 50; i++ {
		_, _ = k.Key(ctx, fj, "nope")
	}
	if f.n != 2 {
		t.Fatal(f.n)
	}
	// Known kids do not fetch until the hour is over.
	_, _ = k.Key(ctx, fj, "f1")
	if f.n != 2 {
		t.Fatal(f.n)
	}
	// A failed refresh keeps the set (and is logged); a set that fails to parse likewise.
	f.err = errors.New("down")
	now = now.Add(KeySetRefresh)
	if _, err := k.Key(ctx, fj, "f1"); err != nil {
		t.Fatal(err)
	}
	f.err, f.body = nil, []byte(`{}`)
	now = now.Add(KeySetMinRetry)
	if _, err := k.Key(ctx, fj, "f1"); err != nil {
		t.Fatal(err)
	}
	if len(logged) != 2 {
		t.Fatal(logged)
	}
	// A day after the last good fetch the set is stale.
	now = time.Unix(t0, 0).Add(KeySetMaxAge + KeySetMinRetry)
	if _, err := k.Key(ctx, fj, "f1"); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	// A refresh that works again restores it; without OnError a failure is silent.
	f.body = jwks2()
	now = now.Add(KeySetMinRetry)
	if _, err := k.Key(ctx, fj, "f1"); err != nil {
		t.Fatal(err)
	}
	// No set at all: unavailable.
	k2 := &KeySets{Fetch: (&fetcher{err: errors.New("down")}).fetch, Now: k.Now}
	if _, err := k2.Key(ctx, fj, "f1"); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	// Pinned sets never fetch.
	n := f.n
	if _, err := k.Key(ctx, p.Issuers[0], "r1"); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Key(ctx, p.Issuers[0], "zz"); !errors.Is(err, ErrToken) {
		t.Fatal(err)
	}
	if f.n != n {
		t.Fatal("pinned set fetched")
	}
}

// gate is a fetcher whose fetches for the issuer slow wait until open is closed.
type gate struct {
	slow    string
	reached chan context.Context
	open    chan struct{}
	n       atomic.Int32
}

func (g *gate) fetch(ctx context.Context, iss *Issuer) ([]byte, error) {
	if iss.Name == g.slow {
		g.n.Add(1)
		g.reached <- ctx
		<-g.open
	}
	return jwks2(), nil
}

// TestKeySetPerIssuer (BR-20): an issuer whose host does not answer holds up neither the tokens of other issuers nor
// those of its own whose key is known; its waiters share one fetch, which survives the request that started it.
func TestKeySetPerIssuer(t *testing.T) {
	var clock atomic.Int64
	clock.Store(t0)
	p, err := ParsePolicy([]byte(policyJSON(nil)))
	ok(t, err)
	slow := p.Issuers[1]
	fast := *slow
	fast.Name, fast.URL, fast.JWKSURL = "other", "https://other.example.org", "https://other.example.org/keys"
	g := &gate{slow: slow.Name, reached: make(chan context.Context, 4), open: make(chan struct{})}
	k := &KeySets{Fetch: g.fetch, Now: func() time.Time { return time.Unix(clock.Load(), 0) }}
	ctx := context.Background()

	first, cancel := context.WithCancel(ctx)
	errs := make(chan error, 2)
	go func() { _, err := k.Key(first, slow, "f1"); errs <- err }()
	fetching := <-g.reached
	cancel() // the first client hangs up: the fetch goes on for the others
	if fetching.Err() != nil {
		t.Fatal("the fetch ends with its first request")
	}
	if _, err := k.Key(ctx, &fast, "f1"); err != nil {
		t.Fatalf("another issuer: %v", err)
	}
	if _, err := k.Key(first, slow, "f1"); !errors.Is(err, ErrUnavailable) || !errors.Is(err, context.Canceled) {
		t.Fatalf("a waiter that gave up: %v", err)
	}
	go func() { _, err := k.Key(ctx, slow, "f1"); errs <- err }()
	close(g.open)
	for range 2 {
		ok(t, <-errs)
	}
	if n := g.n.Load(); n != 1 {
		t.Fatalf("%d fetches", n)
	}

	// An unknown kid makes the broker fetch again; meanwhile the known key of the same issuer is served.
	g.open = make(chan struct{})
	clock.Add(int64(KeySetMinRetry / time.Second))
	go func() { _, err := k.Key(ctx, slow, "nope"); errs <- err }()
	<-g.reached
	if _, err := k.Key(ctx, slow, "f1"); err != nil {
		t.Fatalf("known key during a fetch: %v", err)
	}
	close(g.open)
	if err := <-errs; !errors.Is(err, ErrToken) {
		t.Fatal(err)
	}
}

func FuzzParseKeySet(f *testing.F) {
	f.Add(jwks())
	f.Add(jwks2())
	f.Add([]byte(`{"keys":[{"kty":"EC","kid":"a","crv":"P-256","x":"AA","y":"AA"}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := ParseKeySet(b)
		if err != nil {
			return
		}
		if s.Len() == 0 {
			t.Fatal("empty set accepted")
		}
		if s.Len() > maxKeys {
			t.Fatal("too many keys")
		}
	})
}
