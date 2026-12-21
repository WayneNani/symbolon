package crypto

import (
	"bytes"
	"encoding/hex"
	"errors"
	"sync"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
)

// fixed test authorities, derived deterministically and cached (ML-DSA key generation is not free).
var (
	fixturesOnce             sync.Once
	alice, bob, carol, mallo *AuthorityKeys
)

func fixtures(t testing.TB) (a, b, c, m *AuthorityKeys) {
	t.Helper()
	fixturesOnce.Do(func() {
		alice = mustDerive(t, "alice")
		bob = mustDerive(t, "bob")
		carol = mustDerive(t, "carol")
		mallo = mustDerive(t, "mallory")
	})
	return alice, bob, carol, mallo
}

func mustDerive(t testing.TB, name string) *AuthorityKeys {
	t.Helper()
	k, err := DeriveAuthorityKeys(bytes.Repeat([]byte(name), 16), []byte("authority-"+name))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustCBOR(t testing.TB, v any) []byte {
	t.Helper()
	b, err := cbor.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// flip returns a copy of b with byte i (negative: from the end) XORed with 0x01.
func flip(b []byte, i int) []byte {
	c := bytes.Clone(b)
	if i < 0 {
		i += len(c)
	}
	c[i] ^= 0x01
	return c
}

// withByte returns a copy of b with byte i set to v.
func withByte(b []byte, i int, v byte) []byte {
	c := bytes.Clone(b)
	c[i] = v
	return c
}

func wantErr(t testing.TB, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("error = %v, want %v", got, want)
	}
}

func catchPanic(f func()) (v any) {
	defer func() { v = recover() }()
	f()
	return nil
}

func unmarshalForTest(b []byte, v any) error { return cbor.Unmarshal(b, v) }

// otherSuite returns generation 1 with the generation byte g, or generation 1 itself for g = 1. It is not in suites:
// objects of it are "another generation" that only tests can build.
func otherSuite(g byte) *suite {
	if g == Generation {
		return gen1
	}
	s := *gen1
	s.g = g
	return &s
}
