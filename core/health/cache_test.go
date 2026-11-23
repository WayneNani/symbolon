package health

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
)

var (
	testKey    = crypto.Secret(bytes.Repeat([]byte{7}, crypto.KeySize))
	testHolder = items.ID{1, 2, 3}
)

func openTest(t *testing.T, stored []byte) *Cache {
	t.Helper()
	c, err := OpenCache(testKey, testHolder, stored)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCacheRoundTrip(t *testing.T) { // HE-22, HE-25
	if _, err := OpenCache(testKey[:31], testHolder, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("short key: %v", err)
	}
	c := openTest(t, nil)
	if c.Off() || c.Len() != 0 {
		t.Fatal("fresh cache")
	}
	d1, d2 := crypto.PwnedDigest([]byte("a")), crypto.PwnedDigest([]byte("b"))
	c.put(d1, 3, 1000)
	c.put(d2, 0, 2000)
	c.put(d1, 4, 1500) // replaces
	c.SetOff(true)
	stored := c.Seal(1500)
	if bytes.Contains(stored, []byte(d1)) || bytes.Contains(stored, []byte(d1[:PrefixSize])) {
		t.Fatal("digest or prefix stored")
	}
	r := openTest(t, stored)
	if !r.Off() || r.Len() != 2 {
		t.Fatalf("reopened: off %v, %d entries", r.Off(), r.Len())
	}
	tests := []struct {
		d     string
		now   uint64
		count uint64
		ok    bool
	}{
		{d1, 1500, 4, true},
		{d1, 1500 + PwnedTTL - 1, 4, true},
		{d1, 1500 + PwnedTTL, 0, false},
		{d1, 1500 + PwnedTTL + 1, 0, false},
		{d2, 2000, 0, true},
		{crypto.PwnedDigest([]byte("c")), 1500, 0, false},
	}
	for _, tc := range tests {
		count, ok := r.lookup(tc.d, tc.now)
		if count != tc.count || ok != tc.ok {
			t.Errorf("lookup at %d: %d %v", tc.now, count, ok)
		}
	}
	// Sealing drops what is stale at that time, keeps what is still fresh.
	if n := openTest(t, r.Seal(1500+PwnedTTL)).Len(); n != 1 {
		t.Fatalf("after expiry: %d entries", n)
	}
	if n := openTest(t, r.Seal(1500+PwnedTTL-1)).Len(); n != 2 {
		t.Fatalf("before expiry: %d entries", n)
	}
	r.SetOff(false)
	if openTest(t, r.Seal(0)).Off() {
		t.Fatal("switched on again")
	}
}

func TestCacheFull(t *testing.T) {
	c := openTest(t, nil)
	for i := 0; i < MaxCacheEntries; i++ {
		c.put(fmt.Sprintf("%040X", i), 1, 1)
	}
	if c.Len() != MaxCacheEntries {
		t.Fatalf("%d entries before full", c.Len())
	}
	c.put(fmt.Sprintf("%040X", MaxCacheEntries), 1, 1)
	if c.Len() != MaxCacheEntries {
		t.Fatalf("%d entries", c.Len())
	}
	c.put(fmt.Sprintf("%040X", 0), 2, 1) // an existing entry is still updated
	if n, _ := c.lookup(fmt.Sprintf("%040X", 0), 1); n != 2 {
		t.Fatal("update of a full cache")
	}
	if n := openTest(t, c.Seal(1)).Len(); n != MaxCacheEntries {
		t.Fatalf("a full cache does not survive sealing: %d", n)
	}
}

// sealDoc seals an arbitrary plaintext as the health file of holder.
func sealDoc(t *testing.T, holder items.ID, pt []byte) []byte {
	t.Helper()
	ct, err := crypto.CAEADSeal(testKey, "client-state", ad(holder), pt)
	if err != nil {
		t.Fatal(err)
	}
	b, err := cbor.Marshal(sealedHealth{V: 1, Sealed: ct})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func encodeDoc(t *testing.T, d healthDoc) []byte {
	t.Helper()
	b, err := cbor.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestCacheDiscarded: every stored file that does not decode, open or validate yields an empty cache that is on
// (HE-22); the same content sealed correctly opens.
func TestCacheDiscarded(t *testing.T) {
	tag := func(b byte) []byte { return bytes.Repeat([]byte{b}, tagSize) }
	good := healthDoc{V: 1, PwnedOff: true, Pwned: []pwnedRecord{{Tag: tag(1), Count: 1, At: 1}, {Tag: tag(2), At: 1}}}
	if c := openTest(t, sealDoc(t, testHolder, encodeDoc(t, good))); !c.Off() || c.Len() != 2 {
		t.Fatal("the reference file does not open")
	}
	goodStored := sealDoc(t, testHolder, encodeDoc(t, good))
	// The outer file with v encoded in two bytes: it decodes, but is not canonical.
	if !bytes.HasPrefix(goodStored, []byte{0xa2, 0x61, 'v', 0x01}) {
		t.Fatalf("outer layout %x", goodStored[:4])
	}
	nonCanonicalOuter := append([]byte{0xa2, 0x61, 'v', 0x18, 0x01}, goodStored[4:]...)
	goodInner := encodeDoc(t, good)
	if !bytes.HasPrefix(goodInner, []byte{0xa3, 0x61, 'v', 0x01}) {
		t.Fatalf("inner layout %x", goodInner[:4])
	}
	nonCanonicalInner := append([]byte{0xa3, 0x61, 'v', 0x18, 0x01}, goodInner[4:]...)
	sealedV2, _ := cbor.Marshal(sealedHealth{V: 2, Sealed: mustUnseal(t, goodStored)})
	otherKey := crypto.Secret(bytes.Repeat([]byte{8}, crypto.KeySize))
	wrongKey := (&Cache{key: otherKey, holder: testHolder, off: true, entries: map[string]pwnedRecord{}}).Seal(0)
	outerV2, _ := cbor.Marshal(sealedHealth{V: 2, Sealed: []byte{1}})
	bad := map[string][]byte{
		"not cbor":            {0xff},
		"outer version":       outerV2,
		"outer v2 sealed":     sealedV2,
		"outer non-canonical": nonCanonicalOuter,
		"inner non-canonical": sealDoc(t, testHolder, nonCanonicalInner),
		"wrong key":           wrongKey,
		"wrong holder":        sealDoc(t, items.ID{9}, encodeDoc(t, good)),
		"inner not cbor":      sealDoc(t, testHolder, []byte{0xff}),
		"inner version":       sealDoc(t, testHolder, encodeDoc(t, healthDoc{V: 2, PwnedOff: true, Pwned: []pwnedRecord{}})),
		"short tag":           sealDoc(t, testHolder, encodeDoc(t, healthDoc{V: 1, PwnedOff: true, Pwned: []pwnedRecord{{Tag: tag(1)[:31]}}})),
		"long tag":            sealDoc(t, testHolder, encodeDoc(t, healthDoc{V: 1, PwnedOff: true, Pwned: []pwnedRecord{{Tag: append(tag(1), 0)}}})),
		"unsorted":            sealDoc(t, testHolder, encodeDoc(t, healthDoc{V: 1, PwnedOff: true, Pwned: []pwnedRecord{{Tag: tag(2)}, {Tag: tag(1)}}})),
		"duplicate":           sealDoc(t, testHolder, encodeDoc(t, healthDoc{V: 1, PwnedOff: true, Pwned: []pwnedRecord{{Tag: tag(1)}, {Tag: tag(1)}}})),
		"oversized":           bytes.Repeat([]byte{0}, MaxCacheFile+1),
		"trailing outer":      append(sealDoc(t, testHolder, encodeDoc(t, good)), 0),
	}
	for name, b := range bad {
		c := openTest(t, b)
		if c.Off() || c.Len() != 0 {
			t.Errorf("%s: not discarded", name)
		}
	}
	over := bytes.Repeat([]byte{0}, MaxCacheFile+1)
	if n := testing.AllocsPerRun(5, func() { openHealth(testKey, testHolder, over) }); n != 0 {
		t.Fatalf("an oversized file allocates %v times", n)
	}
	exact := over[:MaxCacheFile]
	if n := testing.AllocsPerRun(5, func() { openHealth(testKey, testHolder, exact) }); n == 0 {
		t.Fatal("a file of exactly MaxCacheFile is not decoded")
	}
}

// mustUnseal returns the sealed field of a stored health file.
func mustUnseal(t *testing.T, stored []byte) []byte {
	t.Helper()
	var f sealedHealth
	if err := cbor.Unmarshal(stored, &f); err != nil {
		t.Fatal(err)
	}
	return f.Sealed
}
