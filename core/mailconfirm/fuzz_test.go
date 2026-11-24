package mailconfirm

import (
	"bytes"
	"strings"
	"testing"
)

// FuzzCheckAddress: an accepted address is printable ASCII without white space, has one '@' and survives
// normalisation unchanged in length.
func FuzzCheckAddress(f *testing.F) {
	for _, s := range []string{"a@b.cd", "x.y+z@mail.example.org", "a@b@c.de", "a\r\n@b.cd", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if CheckAddress(s) != nil {
			return
		}
		for i := range len(s) {
			if s[i] <= ' ' || s[i] >= 0x7f {
				t.Fatalf("accepted a control, space or non-ASCII byte: %q", s)
			}
		}
		if bytes.Count([]byte(s), []byte("@")) != 1 {
			t.Fatalf("accepted %q", s)
		}
		n, err := NormalizeAddress(s)
		if err != nil || len(n) != len(s) {
			t.Fatalf("normalisation of %q: %q, %v", s, n, err)
		}
	})
}

// FuzzOpen feeds server-controlled sealed addresses to Open under a fixed key: it never panics and only returns
// addresses that pass CheckAddress.
func FuzzOpen(f *testing.F) {
	id := [IDSize]byte{1}
	e, _ := Seal(key(7), KindShare, id, "a@b.cd")
	f.Add(e)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		a, err := Open(key(7), KindShare, id, b)
		if err != nil {
			return
		}
		if CheckAddress(a) != nil {
			t.Fatalf("Open returned an invalid address %q", a)
		}
	})
}

// FuzzCheckCode: an accepted code is six ASCII digits.
func FuzzCheckCode(f *testing.F) {
	f.Add("123456")
	f.Add("12345x")
	f.Fuzz(func(t *testing.T, s string) {
		if CheckCode(s) != nil {
			return
		}
		if len(s) != CodeDigits || strings.Trim(s, "0123456789") != "" {
			t.Fatalf("accepted %q", s)
		}
	})
}
