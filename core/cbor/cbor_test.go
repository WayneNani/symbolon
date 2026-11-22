package cbor

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math"
	"math/big"
	"testing"
)

type sample struct {
	A uint64 `cbor:"a"`
	B string `cbor:"b"`
	C []byte `cbor:"c,omitempty"`
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestMarshalIsDeterministic(t *testing.T) {
	m1 := map[string]uint64{"zz": 1, "a": 2, "bb": 3}
	m2 := map[string]uint64{"bb": 3, "zz": 1, "a": 2}
	b1, err := Marshal(m1)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := Marshal(m2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b1, b2) {
		t.Fatalf("not deterministic: %x vs %x", b1, b2)
	}
	// Core deterministic order: shorter keys first, then bytewise: "a", "bb", "zz".
	if got, want := hex.EncodeToString(b1), "a36161026262620362"+"7a7a01"; got != want {
		t.Fatalf("encoding %s, want %s", got, want)
	}
}

func TestMarshalRejectsNaNAndInf(t *testing.T) {
	for _, f := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		if _, err := Marshal(f); err == nil {
			t.Fatalf("Marshal(%v) succeeded", f)
		}
	}
}

func TestRoundTrip(t *testing.T) {
	in := sample{A: 7, B: "x", C: []byte{1, 2}}
	b, err := Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out sample
	if err := Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.A != in.A || out.B != in.B || !bytes.Equal(out.C, in.C) {
		t.Fatalf("round trip mismatch: %+v", out)
	}
}

func TestUnmarshalRejects(t *testing.T) {
	tests := []struct {
		name string
		hex  string
		into func() any
		want error // nil means: any error
	}{
		{"non-minimal integer 23 as 0x1817", "1817", func() any { return new(uint64) }, ErrNotCanonical},
		{"unsorted map keys", "a2617a016161" + "02", func() any { return new(map[string]uint64) }, ErrNotCanonical},
		{"duplicate map key", "a2616101616102", func() any { return new(map[string]uint64) }, nil},
		{"indefinite-length array", "9f0102ff", func() any { return new([]uint64) }, nil},
		{"indefinite-length byte string", "5f4101ff", func() any { return new([]byte) }, nil},
		{"tag", "c11a514b67b0", func() any { return new(any) }, nil},
		{"unknown struct field", "a3616101616262787861780a", func() any { return new(sample) }, nil},
		{"invalid utf-8", "62c328", func() any { return new(string) }, nil},
		{"NaN", "f97e00", func() any { return new(float64) }, nil},
		{"Inf", "f97c00", func() any { return new(float64) }, nil},
		{"trailing data", "0101", func() any { return new(uint64) }, nil},
		{"truncated", "62c3", func() any { return new(string) }, nil},
		{"empty input", "", func() any { return new(uint64) }, nil},
		{"omitempty field present but empty", "a361610161626178616340", func() any { return new(sample) }, ErrNotCanonical},
		{"nesting too deep", stringsRepeat("81", 20) + "00", func() any { return new(any) }, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := Unmarshal(mustHex(t, tc.hex), tc.into())
			if err == nil {
				t.Fatal("accepted invalid input")
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("error %v, want %v", err, tc.want)
			}
		})
	}
}

func TestUnmarshalTooLarge(t *testing.T) {
	big := make([]byte, MaxInput+1)
	if err := Unmarshal(big, new(any)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("got %v, want ErrTooLarge", err)
	}
	// Exactly MaxInput bytes is still within the limit: the input fails for another reason (trailing data),
	// never with ErrTooLarge. Pins the boundary (mutation testing: `>` vs `>=`).
	atLimit := make([]byte, MaxInput)
	if err := Unmarshal(atLimit, new(any)); err == nil || errors.Is(err, ErrTooLarge) {
		t.Fatalf("input of exactly MaxInput bytes: got %v, want a non-size decode error", err)
	}
}

func TestUnmarshalNilTarget(t *testing.T) {
	if err := Unmarshal([]byte{0x01}, nil); err == nil {
		t.Fatal("accepted nil target")
	}
}

func TestMarshalUnsupportedType(t *testing.T) {
	if _, err := Marshal(make(chan int)); err == nil {
		t.Fatal("encoded a channel")
	}
}

// asymmetric decodes anything but refuses to encode, to exercise the re-encode error path.
type asymmetric struct{}

func (*asymmetric) UnmarshalCBOR([]byte) error  { return nil }
func (asymmetric) MarshalCBOR() ([]byte, error) { return nil, errors.New("no encoding") }

func TestUnmarshalReencodeFailure(t *testing.T) {
	if err := Unmarshal([]byte{0x01}, new(asymmetric)); err == nil || errors.Is(err, ErrNotCanonical) {
		t.Fatalf("got %v, want re-encode error", err)
	}
}

func TestMustPanicsOnError(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("must did not panic")
		}
	}()
	must(0, errors.New("boom"))
}

func stringsRepeat(s string, n int) string {
	var b bytes.Buffer
	for range n {
		b.WriteString(s)
	}
	return b.String()
}

func FuzzUnmarshal(f *testing.F) {
	for _, s := range []string{"00", "a26161016162617a", "83010203", "1817", "9f0102ff", "c11a514b67b0", "f97e00"} {
		b, _ := hex.DecodeString(s)
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		var v any
		if err := Unmarshal(data, &v); err != nil {
			return
		}
		// Anything accepted must re-encode to exactly the input.
		re, err := Marshal(v)
		if err != nil {
			t.Fatalf("accepted input does not re-encode: %v", err)
		}
		if !bytes.Equal(re, data) {
			t.Fatalf("accepted non-canonical input %x (re-encoded %x)", data, re)
		}
	})
}

// TestUnmarshalDecodeErrorWins checks that a decoder limit is enforced even when the target already holds a value
// whose canonical encoding equals the input: the decoder rejects an array above MaxArrayElements before writing
// the target, so only the decode error (not the canonical re-encoding check) catches it.
func TestUnmarshalDecodeErrorWins(t *testing.T) {
	v := make([]bool, 65537)
	data, err := Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := Unmarshal(data, &v); err == nil || errors.Is(err, ErrNotCanonical) {
		t.Fatal("array above MaxArrayElements accepted or not reported as a decode error:", err)
	}
	ok := make([]bool, 65536)
	data, err = Marshal(ok)
	if err != nil {
		t.Fatal(err)
	}
	if err := Unmarshal(data, &ok); err != nil {
		t.Fatal("array of MaxArrayElements", err)
	}
}

// TestMarshalRejectsTags checks that the encoder never emits a CBOR tag: a big integer outside the CBOR integer
// range would need tag 2 (bignum).
func TestMarshalRejectsTags(t *testing.T) {
	if _, err := Marshal(new(big.Int).Lsh(big.NewInt(1), 70)); err == nil {
		t.Fatal("bignum encoded with a tag")
	}
}
