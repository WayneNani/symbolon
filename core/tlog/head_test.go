package tlog

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
)

func acct(b byte) [AccountSize]byte {
	var a [AccountSize]byte
	for i := range a {
		a[i] = b + byte(i)
	}
	return a
}

// The leaf encoding is fixed: the server builds the same bytes in SQL (TL-11), and this vector is shared with its
// test.
func TestLeafVector(t *testing.T) {
	l := NewLeaf(acct(1), 300, Hash{0xee})
	a := acct(1)
	if l.Account != crypto.Hash(crypto.Label("tlog-account"), a[:]) {
		t.Fatal("tag")
	}
	want := "a46176016373657119012c65656e7472795820ee00000000000000000000000000000000000000000000000000000000000000" +
		"676163636f756e745820" + hex.EncodeToString(l.Account[:])
	if got := hex.EncodeToString(l.Encode()); got != want {
		t.Fatalf("encoding %s", got)
	}
	if !bytes.Equal(l.Input(), append([]byte("symbolon/v1/tlog-leaf"), l.Encode()...)) {
		t.Fatal("input")
	}
	if l.Hash() != LeafHash(l.Input()) {
		t.Fatal("hash")
	}
	d, err := DecodeLeaf(l.Encode())
	if err != nil || d != l {
		t.Fatalf("round trip: %v", err)
	}
}

func TestDecodeLeafRejects(t *testing.T) {
	good := NewLeaf(acct(2), 5, Hash{1}).Encode()
	v2 := NewLeaf(acct(2), 5, Hash{1})
	v2.V = 2
	extra, _ := cbor.Marshal(map[string]any{"v": 1, "account": make([]byte, 32), "seq": 1, "entry": make([]byte, 32), "x": 1})
	short, _ := cbor.Marshal(map[string]any{"v": 1, "account": make([]byte, 31), "seq": 1, "entry": make([]byte, 32)})
	for name, b := range map[string][]byte{
		"empty":       nil,
		"version 2":   v2.Encode(),
		"unknown key": extra,
		"short tag":   short,
		"trailing":    append(bytes.Clone(good), 0),
		"oversized":   append(bytes.Clone(good), make([]byte, MaxLeaf)...),
	} {
		if _, err := DecodeLeaf(b); !errors.Is(err, ErrMalformed) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// A leaf of exactly MaxLeaf bytes reaches the decoder (the size limit is not off by one).
	if _, err := DecodeLeaf(make([]byte, MaxLeaf)); !errors.Is(err, ErrMalformed) {
		t.Fatal("128 zero bytes")
	}
}

func TestCosign(t *testing.T) {
	k := crypto.GenerateAuthorityKeys()
	other := crypto.GenerateAuthorityKeys()
	hd := NewHead("https://vault.example.org", 7, Hash{3})
	c := Cosign(k, hd, 1000)
	d, err := DecodeCosig(c.Encode())
	if err != nil {
		t.Fatal(err)
	}
	kid, err := d.Verify(hd)
	if err != nil || kid != k.Kid() {
		t.Fatalf("verify: %v", err)
	}
	if kid, err := d.Kid(); err != nil || kid != k.Kid() {
		t.Fatalf("kid: %v", err)
	}
	for name, h2 := range map[string]Head{
		"size":    NewHead(hd.Origin, 8, hd.Root),
		"root":    NewHead(hd.Origin, 7, Hash{4}),
		"origin":  NewHead("https://other.example.org", 7, hd.Root),
		"version": {V: 2, Origin: hd.Origin, Size: 7, Root: hd.Root},
	} {
		if _, err := d.Verify(h2); !errors.Is(err, ErrSignature) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	later := d
	later.Time++
	if _, err := later.Verify(hd); !errors.Is(err, ErrSignature) {
		t.Fatal("time not signed")
	}
	swapped := d
	swapped.Witness = other.Bundle().Bytes()
	if _, err := swapped.Verify(hd); !errors.Is(err, ErrSignature) {
		t.Fatal("other witness")
	}
	badBundle := d
	badBundle.Witness = []byte{1, 2}
	if _, err := badBundle.Verify(hd); !errors.Is(err, ErrMalformed) {
		t.Fatal("bundle")
	}
	if _, err := badBundle.Kid(); !errors.Is(err, ErrMalformed) {
		t.Fatal("kid of a bad bundle")
	}
	badSig := d
	badSig.Sig = []byte{1}
	if _, err := badSig.Verify(hd); !errors.Is(err, ErrMalformed) {
		t.Fatal("signature encoding")
	}
}

func TestDecodeCosigRejects(t *testing.T) {
	k := crypto.GenerateAuthorityKeys()
	c := Cosign(k, NewHead("https://vault.example.org", 1, Hash{}), 1)
	v2 := c
	v2.V = 2
	big := c
	big.Sig = make([]byte, MaxCosig)
	for name, b := range map[string][]byte{
		"empty":     nil,
		"version":   v2.Encode(),
		"oversized": big.Encode(),
		"trailing":  append(c.Encode(), 0),
	} {
		if _, err := DecodeCosig(b); !errors.Is(err, ErrMalformed) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, err := DecodeCosig(make([]byte, MaxCosig)); !errors.Is(err, ErrMalformed) {
		t.Fatal("MaxCosig zero bytes")
	}
}

func TestWitnessState(t *testing.T) {
	const origin = "https://vault.example.org"
	lh := leafHashes(inputs(9))
	s := NewWitnessState(origin)
	if s.Size != 0 || s.Root != EmptyRoot() {
		t.Fatal("empty state")
	}
	d, err := DecodeWitnessState(s.Encode())
	if err != nil || d != s {
		t.Fatalf("round trip: %v", err)
	}
	head := func(n int) Head { return NewHead(origin, uint64(n), Root(lh[:n])) }
	proof := func(m, n int) []Hash { p, _ := ConsistencyProof(lh[:n], uint64(m)); return p }

	// An empty head with a root other than the empty one is a split: the state would not decode again.
	if got, err := s.Advance(NewHead(origin, 0, Hash{1}), nil); !errors.Is(err, ErrSplit) || got != s {
		t.Fatalf("empty head with another root: %v", err)
	}
	if got, err := s.Advance(NewHead(origin, 0, EmptyRoot()), nil); err != nil || got != s {
		t.Fatalf("empty head: %v", err)
	}
	s3, err := s.Advance(head(3), nil)
	if err != nil || s3.Size != 3 || s3.Root != head(3).Root {
		t.Fatalf("first head: %v", err)
	}
	s8, err := s3.Advance(head(8), proof(3, 8))
	if err != nil || s8.Size != 8 {
		t.Fatalf("extension: %v", err)
	}
	if again, err := s8.Advance(head(8), nil); err != nil || again != s8 {
		t.Fatalf("refresh: %v", err)
	}
	for _, tc := range []struct {
		name  string
		h     Head
		proof []Hash
		want  error
	}{
		{"rollback", head(3), nil, ErrRollback},
		{"same size, other root", NewHead(origin, 8, Hash{1}), nil, ErrSplit},
		{"bad proof", head(9), proof(3, 9), ErrSplit},
		{"no proof", head(9), nil, ErrSplit},
		{"other origin", NewHead("https://evil.example.org", 9, head(9).Root), proof(8, 9), ErrOrigin},
		{"other origin after", NewHead("https://zzz.example.org", 9, head(9).Root), proof(8, 9), ErrOrigin},
		{"version", Head{V: 2, Origin: origin, Size: 9, Root: head(9).Root}, proof(8, 9), ErrMalformed},
	} {
		got, err := s8.Advance(tc.h, tc.proof)
		if !errors.Is(err, tc.want) || got != s8 {
			t.Fatalf("%s: %v", tc.name, err)
		}
	}
	if _, err := s8.Advance(head(9), proof(8, 9)); err != nil {
		t.Fatal(err)
	}
}

func TestDecodeWitnessStateRejects(t *testing.T) {
	v2 := NewWitnessState("o")
	v2.V = 2
	noRoot := WitnessState{V: 1, Origin: "o"}
	sized := WitnessState{V: 1, Origin: "o", Size: 1}
	for name, b := range map[string][]byte{
		"garbage": {0xff},
		"version": v2.Encode(),
		"root":    noRoot.Encode(),
	} {
		if _, err := DecodeWitnessState(b); !errors.Is(err, ErrMalformed) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, err := DecodeWitnessState(sized.Encode()); err != nil {
		t.Fatal("a non-empty state may have any root")
	}
}

// nonCanonical re-encodes the value 1 of the first key ("v") with a two-byte integer head: it decodes to the same
// value but is not canonical.
func nonCanonical(t *testing.T, b []byte) []byte {
	t.Helper()
	i := bytes.Index(b, []byte{0x61, 'v', 0x01})
	if i < 0 {
		t.Fatal("no v: 1")
	}
	out := append(bytes.Clone(b[:i+2]), 0x18, 0x01)
	return append(out, b[i+3:]...)
}

func TestDecodersRejectNonCanonical(t *testing.T) {
	k := crypto.GenerateAuthorityKeys()
	if _, err := DecodeLeaf(nonCanonical(t, NewLeaf(acct(1), 1, Hash{}).Encode())); !errors.Is(err, ErrMalformed) {
		t.Fatal("leaf")
	}
	c := Cosign(k, NewHead("o", 1, Hash{}), 1)
	if _, err := DecodeCosig(nonCanonical(t, c.Encode())); !errors.Is(err, ErrMalformed) {
		t.Fatal("cosig")
	}
	if _, err := DecodeWitnessState(nonCanonical(t, NewWitnessState("o").Encode())); !errors.Is(err, ErrMalformed) {
		t.Fatal("witness state")
	}
}

// The size limits refuse oversized input before the decoder runs; input of exactly the limit reaches it.
func TestDecoderBoundAllocations(t *testing.T) {
	for _, tc := range []struct {
		name  string
		limit int
		dec   func([]byte)
	}{
		{"leaf", MaxLeaf, func(b []byte) { _, _ = DecodeLeaf(b) }},
		{"cosig", MaxCosig, func(b []byte) { _, _ = DecodeCosig(b) }},
	} {
		over, at := bytes.Repeat([]byte{0xa1}, tc.limit+1), bytes.Repeat([]byte{0xa1}, tc.limit)
		if n := testing.AllocsPerRun(10, func() { tc.dec(over) }); n != 0 {
			t.Fatalf("%s: %v allocations for oversized input", tc.name, n)
		}
		if n := testing.AllocsPerRun(10, func() { tc.dec(at) }); n == 0 {
			t.Fatalf("%s: input of exactly the limit did not reach the decoder", tc.name)
		}
	}
}

// TestRule_TL15_Ahead: a co-signature may lie at most MaxAhead seconds after the verifier's clock; 2^63 and the
// largest time are refused, a time in the past never.
func TestRule_TL15_Ahead(t *testing.T) {
	const now = 1_800_000_000
	for _, c := range []struct {
		time uint64
		want bool
	}{
		{0, false},
		{now - 1, false},
		{now, false},
		{now + MaxAhead, false},
		{now + MaxAhead + 1, true},
		{1 << 63, true},
		{^uint64(0), true},
	} {
		if got := Ahead(c.time, now); got != c.want {
			t.Fatalf("Ahead(%d, %d) = %v", c.time, uint64(now), got)
		}
	}
	if MaxAhead != 600 {
		t.Fatal("TL-15 tolerates 600 seconds")
	}
}
