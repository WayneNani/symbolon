package tufpq

import (
	"bytes"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/tuf"
)

// FuzzParseCredentials: the credentials file (PQ-1b) never panics the parser, and an accepted file re-encodes to a
// file that parses to the same encoding.
func FuzzParseCredentials(f *testing.F) {
	c, err := NewCredentials(1, vectorNonce)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(c.Marshal())
	key := func(b byte) string { return strings.Repeat(string("0123456789abcdef"[b%16]), 2*keyIDSize) }
	for _, k := range []Credential{
		{Name: "A", ID: "ab01", Roles: map[string]string{tuf.RoleRoot: key(1), tuf.RoleTargets: key(2)}},
		{Name: "B", ID: "ab02", Roles: map[string]string{tuf.RoleRelease: key(3)}},
	} {
		if err := c.Put(k); err != nil {
			f.Fatal(err)
		}
	}
	f.Add(c.Marshal())
	f.Add([]byte(`{"epoch":1,"nonce":"","keys":null}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := ParseCredentials(b)
		if err != nil {
			return
		}
		enc := c.Marshal()
		again, err := ParseCredentials(enc)
		if err != nil {
			t.Fatalf("re-encoded file rejected: %v", err)
		}
		if !bytes.Equal(again.Marshal(), enc) {
			t.Fatal("encoding not stable")
		}
	})
}

// FuzzParsePassword: a typed root password (PQ-1c) never panics the parser; an accepted one has 32 characters of the
// alphabet and parses to itself.
func FuzzParsePassword(f *testing.F) {
	p := GeneratePassword()
	f.Add([]byte(p.Groups()))
	f.Add([]byte(strings.ToUpper(string(p))))
	f.Add([]byte("abcd-efgh ijkl"))
	f.Fuzz(func(t *testing.T, s []byte) {
		p, err := ParsePassword(s)
		if err != nil {
			return
		}
		if len(p) != PasswordLength {
			t.Fatalf("length %d", len(p))
		}
		for _, c := range p {
			if !strings.ContainsRune(alphabet, rune(c)) {
				t.Fatalf("character %q", c)
			}
		}
		again, err := ParsePassword(p)
		if err != nil || !bytes.Equal(again, p) {
			t.Fatalf("not idempotent: %v", err)
		}
	})
}
