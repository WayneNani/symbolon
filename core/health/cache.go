package health

import (
	"bytes"
	"slices"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
)

// Health file of spec 10 HE-22: the breach-check cache and the opt-out, sealed under K_state like every local cache
// file (07 CS-2), with counter 0.

const (
	// CacheFile is the file name of the health file beside the client state (07 CS-2).
	CacheFile = "health"
	// PwnedTTL is how long a cached result is used, in seconds (HE-22).
	PwnedTTL = 7 * 86400
	// MaxCacheEntries bounds the cached results.
	MaxCacheEntries = 65536
	// MaxCacheFile bounds a stored health file before it is decoded.
	MaxCacheFile = 4 << 20

	cacheVersion = 1
	labelState   = "client-state"
	labelPwned   = "health-pwned"
	tagSize      = crypto.MACSize
)

// healthDoc is the decrypted content of the health file.
type healthDoc struct {
	V        uint64        `cbor:"v"`
	PwnedOff bool          `cbor:"pwned_off"`
	Pwned    []pwnedRecord `cbor:"pwned"`
}

type pwnedRecord struct {
	Tag   []byte `cbor:"tag"`
	Count uint64 `cbor:"count"`
	At    uint64 `cbor:"at"`
}

// sealedHealth is the stored file {v: 1, sealed}.
type sealedHealth struct {
	V      uint64 `cbor:"v"`
	Sealed []byte `cbor:"sealed"`
}

// fileAD is the associated data of a local file (07 CS-2), the same structure as the client state's.
type fileAD struct {
	Holder  items.ID `cbor:"holder"`
	File    string   `cbor:"file"`
	Counter uint64   `cbor:"counter"`
}

// Cache is the opened health file of one holder.
type Cache struct {
	key     crypto.Secret
	holder  items.ID
	off     bool
	entries map[string]pwnedRecord // by tag
}

// OpenCache opens a stored health file (nil for none) under K_state. A file that does not decode, open or
// validate is discarded, so the cache starts empty (HE-22: it holds nothing that cannot be fetched again). Only a
// state key of the wrong size is an error (ErrInvalid).
func OpenCache(key crypto.Secret, holder items.ID, stored []byte) (*Cache, error) {
	if len(key) != crypto.KeySize {
		return nil, ErrInvalid
	}
	c := &Cache{key: key, holder: holder, entries: map[string]pwnedRecord{}}
	doc, ok := openHealth(key, holder, stored)
	if !ok {
		return c, nil
	}
	c.off = doc.PwnedOff
	for _, r := range doc.Pwned {
		c.entries[string(r.Tag)] = r
	}
	return c, nil
}

// ad returns the associated data of the health file of holder.
func ad(holder items.ID) []byte {
	b, _ := cbor.Marshal(fileAD{Holder: holder, File: CacheFile}) // fixed types always encode
	return b
}

// openHealth decodes, opens and validates a stored health file.
func openHealth(key crypto.Secret, holder items.ID, stored []byte) (*healthDoc, bool) {
	if len(stored) > MaxCacheFile {
		return nil, false
	}
	var f sealedHealth
	if err := cbor.Unmarshal(stored, &f); err != nil {
		return nil, false
	}
	if f.V != cacheVersion {
		return nil, false
	}
	pt, err := crypto.CAEADOpen(key, labelState, ad(holder), f.Sealed)
	if err != nil {
		return nil, false
	}
	var doc healthDoc
	if err := cbor.Unmarshal(pt, &doc); err != nil {
		return nil, false
	}
	return &doc, doc.valid()
}

// valid checks the decoded content: version 1 and 32-byte tags in strictly ascending order. The number of records
// is bounded by the CBOR decoder's array limit (65 536 = MaxCacheEntries).
func (d *healthDoc) valid() bool {
	if d.V != cacheVersion {
		return false
	}
	var prev []byte
	for _, r := range d.Pwned {
		if len(r.Tag) != tagSize {
			return false
		}
		if bytes.Compare(r.Tag, prev) <= 0 {
			return false
		}
		prev = r.Tag
	}
	return true
}

// Off reports whether the breach check is switched off on this device (HE-25).
func (c *Cache) Off() bool { return c.off }

// SetOff switches the breach check off or on (HE-25).
func (c *Cache) SetOff(off bool) { c.off = off }

// Len returns the number of cached results (expired ones included until Seal drops them).
func (c *Cache) Len() int { return len(c.entries) }

// tag is the cache key of a digest: MAC(K_state, "health-pwned", digest) (HE-22).
func (c *Cache) tag(digest string) string {
	t, _ := crypto.MAC(c.key, labelPwned, []byte(digest)) // the key size is checked in OpenCache
	return string(t)
}

// fresh reports whether a record is still usable at now.
func fresh(r pwnedRecord, now uint64) bool { return now < r.At+PwnedTTL }

// lookup returns the cached count of a digest if it is fresh.
func (c *Cache) lookup(digest string, now uint64) (uint64, bool) {
	r, ok := c.entries[c.tag(digest)]
	if !ok {
		return 0, false
	}
	if !fresh(r, now) {
		return 0, false
	}
	return r.Count, true
}

// put records the count of a digest at now; a full cache takes no new entries.
func (c *Cache) put(digest string, count, now uint64) {
	t := c.tag(digest)
	if _, ok := c.entries[t]; !ok {
		if len(c.entries) > MaxCacheEntries-1 {
			return
		}
	}
	c.entries[t] = pwnedRecord{Tag: []byte(t), Count: count, At: now}
}

// Seal returns the stored health file with the results that are fresh at now (HE-22).
func (c *Cache) Seal(now uint64) []byte {
	doc := healthDoc{V: cacheVersion, PwnedOff: c.off, Pwned: []pwnedRecord{}}
	for _, r := range c.entries {
		if fresh(r, now) {
			doc.Pwned = append(doc.Pwned, r)
		}
	}
	slices.SortFunc(doc.Pwned, func(a, b pwnedRecord) int { return bytes.Compare(a.Tag, b.Tag) })
	pt, _ := cbor.Marshal(doc)                                     // fixed types always encode
	ct, _ := crypto.CAEADSeal(c.key, labelState, ad(c.holder), pt) // the key size is checked in OpenCache
	b, _ := cbor.Marshal(sealedHealth{V: cacheVersion, Sealed: ct})
	return b
}
