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

// The whole Go half of the nightly comparison without cbor2, with its seed and number of cases: a rule that core/cbor
// adds and the generator does not know fails in the pull request (CI job go), not in the next night.
func TestMarshalRoundTrip(t *testing.T) {
	m := newCorpus().addGenerated(1, 20000)
	if err := m.err(); err != nil {
		t.Fatal(err)
	}
	if m.Allowed < 10000 || m.Forbidden < 5000 {
		t.Fatalf("the generator no longer covers both kinds: %+v", m)
	}
}

// roundTrip notices a disagreement in both directions.
func TestRoundTripDisagreement(t *testing.T) {
	var m Marshal
	m.roundTrip(uint64(1), []byte{0xf9, 0x3e, 0x00}) // allowed value, refused encoding
	if m != (Marshal{Allowed: 1, Rejected: 1}) || m.err() == nil {
		t.Fatalf("%+v", m)
	}
	m = Marshal{}
	m.roundTrip(1.5, []byte{0x01}) // forbidden value, accepted encoding
	if m != (Marshal{Forbidden: 1, Accepted: 1}) || m.err() == nil {
		t.Fatalf("%+v", m)
	}
}

func TestAllowed(t *testing.T) {
	for _, v := range []any{uint64(1), int64(-1), "a", []byte{1}, true, []any{}, []any{"a", []any{uint64(1)}},
		map[string]any{"a": uint64(1)}, map[uint64]any{}} {
		if !allowed(v) {
			t.Errorf("%v: not allowed", v)
		}
	}
	for _, v := range []any{1.5, []any{"a", 1.5}, map[string]any{"a": []any{1.5}}, map[uint64]any{1: "a"},
		map[string]any{"a": map[uint64]any{1: "a"}}} {
		if allowed(v) {
			t.Errorf("%v: allowed", v)
		}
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
