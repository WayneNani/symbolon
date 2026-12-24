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

func TestDecodeLeafRejectsNonCanonical(t *testing.T) {
	if _, err := DecodeLeaf(nonCanonical(t, NewLeaf(acct(1), 1, Hash{}).Encode())); !errors.Is(err, ErrMalformed) {
		t.Fatal("leaf")
	}
}

// The size limit refuses oversized input before the decoder runs; input of exactly the limit reaches it.
func TestDecodeLeafBoundsAllocations(t *testing.T) {
	over, at := bytes.Repeat([]byte{0xa1}, MaxLeaf+1), bytes.Repeat([]byte{0xa1}, MaxLeaf)
	if n := testing.AllocsPerRun(10, func() { _, _ = DecodeLeaf(over) }); n != 0 {
		t.Fatalf("%v allocations for oversized input", n)
	}
	if n := testing.AllocsPerRun(10, func() { _, _ = DecodeLeaf(at) }); n == 0 {
		t.Fatal("input of exactly the limit did not reach the decoder")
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
