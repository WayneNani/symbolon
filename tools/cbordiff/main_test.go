package main

import (
	"bytes"
	"errors"
	"math"
	"math/rand/v2"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
)

func TestParseFuzzFile(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want []byte
		ok   bool
	}{
		{"bytes", "go test fuzz v1\n[]byte(\"\\x81\\x00a\")\n", []byte{0x81, 0x00, 'a'}, true},
		{"empty", "go test fuzz v1\n[]byte(\"\")\n", []byte{}, true},
		{"wrong header", "go test fuzz v2\n[]byte(\"\")\n", nil, false},
		{"two values", "go test fuzz v1\n[]byte(\"\")\nint(1)\n", nil, false},
		{"not bytes", "go test fuzz v1\nstring(\"a\")\n", nil, false},
		{"no closing paren", "go test fuzz v1\n[]byte(\"a\"\n", nil, false},
		{"bad literal", "go test fuzz v1\n[]byte(\"a)\n", nil, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseFuzzFile([]byte(tc.in))
			if (err == nil) != tc.ok {
				t.Fatalf("err = %v, want ok=%v", err, tc.ok)
			}
			if tc.ok && !bytes.Equal(got, tc.want) {
				t.Fatalf("got %x, want %x", got, tc.want)
			}
		})
	}
}

// The generator's float encoding must agree with core/cbor's shortest-float encoding.
func TestEncodeFloatShortestMatchesMarshal(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 7))
	for range 5000 {
		f := randomFloat(rng)
		want, err := cbor.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		if got := encodeFloatShortest(f); !bytes.Equal(got, want) {
			t.Fatalf("%v (%016x): got %x, want %x", f, math.Float64bits(f), got, want)
		}
	}
}

// Canonically generated items are accepted by core/cbor, except keys Go cannot hash (integers below -2^63) and the
// types the encoding rules forbid at every depth (floats, non-text map keys, simple values; 01 EN-1…EN-3).
func TestCanonicalGeneratorAccepted(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	accepted := 0
	for range 5000 {
		b := (&gen{rng: rng}).item(0)
		r := verdict(b)
		if r.Accept {
			accepted++
		}
		if !r.Accept && r.Reason != "map-key-type" && r.Reason != "type" {
			t.Fatalf("canonical item %x rejected: %s (%s)", b, r.Reason, r.Error)
		}
	}
	if accepted < 1000 {
		t.Fatalf("only %d of 5000 canonical items accepted", accepted)
	}
}

func TestClassify(t *testing.T) {
	if got := classify(cbor.ErrNotCanonical); got != "non-canonical" {
		t.Fatal(got)
	}
	if got := classify(cbor.ErrTooLarge); got != "too-large" {
		t.Fatal(got)
	}
	if got := classify(cbor.ErrType); got != "type" {
		t.Fatal(got)
	}
	if got := classify(errors.New("cbor: invalid additional information 28 for type tag")); got != "malformed" {
		t.Fatal(got)
	}
	if got := classify(errors.New("something new")); got != "other" {
		t.Fatal(got)
	}
}
