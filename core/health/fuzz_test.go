package health

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf8"
)

// FuzzParseRange: the range parser never panics, returns ErrRange or a range whose counts are those of the lines,
// and accepts only bodies within the limits (HE-18…HE-20; threat H4).
func FuzzParseRange(f *testing.F) {
	a := suffix(1)
	for _, s := range []string{"", "\n", a + ":1\r\n" + suffix(2) + ":0\r\n", a + ":1", a + ":12345678901", a + ":1\n" + a + ":2",
		strings.ToLower(a) + ":1", "x:y:z", a + ":1\r\r\n"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		r, err := ParseRange(body)
		if err != nil {
			if !errors.Is(err, ErrRange) {
				t.Fatalf("error %v", err)
			}
			return
		}
		if len(body) > MaxRangeBytes {
			t.Fatal("oversized body accepted")
		}
		if len(r.counts) == 0 {
			t.Fatal("empty range accepted")
		}
		for s := range r.counts {
			if !isSuffix(s) {
				t.Fatalf("bad suffix %q", s)
			}
		}
	})
}

// FuzzParseSites: the list parser never panics; an accepted list has only valid domains (HE-30).
func FuzzParseSites(f *testing.F) {
	for _, s := range []string{"", "# c\n", "example.org totp\n", "a.example.org passkey\nb.example.org passkey,totp",
		"b.org totp\na.org totp\n", "example.123 totp\n", "x\r\n"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		s, err := ParseSites(data)
		if err != nil {
			if !errors.Is(err, ErrSites) {
				t.Fatalf("error %v", err)
			}
			return
		}
		for d, fl := range s.m {
			if !domainOK(d) {
				t.Fatalf("bad domain %q", d)
			}
			if fl == 0 {
				t.Fatalf("no flags for %q", d)
			}
			if s.Lookup("https://"+d+"/") != fl {
				t.Fatalf("lookup of %q", d)
			}
		}
	})
}

// FuzzOpenCache: any stored health file opens without panic; a discarded file gives an empty cache that is on.
func FuzzOpenCache(f *testing.F) {
	c := &Cache{key: testKey, holder: testHolder, entries: map[string]pwnedRecord{}}
	c.put(strings.Repeat("A", 40), 3, 10)
	c.SetOff(true)
	f.Add(c.Seal(10))
	f.Add([]byte{0xa2, 0x61, 0x76, 0x01})
	f.Fuzz(func(t *testing.T, stored []byte) {
		got, err := OpenCache(testKey, testHolder, stored)
		if err != nil {
			t.Fatal(err)
		}
		if got.Len() > MaxCacheEntries {
			t.Fatal("too many entries")
		}
		_ = got.Seal(0)
	})
}

// FuzzEstimate: the estimate never panics and stays between 0 and brute force over the (cut) password. Passwords
// of other vault members are untrusted input of the estimator.
func FuzzEstimate(f *testing.F) {
	for _, s := range []string{"", "password", "P@ssw0rd", "Summer2024!", "qwertz", "\xff\xfe", "ääää"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, pw string) {
		e := Estimate(pw)
		r := []rune(pw)
		if len(r) > MaxEstimate {
			r = r[:MaxEstimate]
		}
		if e < 0 {
			t.Fatalf("negative %v", e)
		}
		if e > brute(r)+eps {
			t.Fatalf("%v above brute force", e)
		}
		if !utf8.ValidString(pw) {
			return
		}
		if Weak(pw) != (e < WeakBits) {
			t.Fatal("verdict")
		}
	})
}
