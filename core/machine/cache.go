package machine

import (
	"encoding/hex"
	"math"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

// MaxCacheFile bounds a stored cache entry before it is decoded.
const MaxCacheFile = 8 << 20

// Entry is the decrypted content of one cache entry (MS-2): the vault, the accepted head it was built from, when it
// was fetched, its TTL, and the decrypted secrets of that head sorted by item id. It prints as crypto.Redacted.
type Entry struct {
	Vault   logs.ID
	Head    logs.Hash
	Fetched uint64
	TTL     uint64
	Secrets []Secret
}

// String returns crypto.Redacted.
func (Entry) String() string { return crypto.Redacted }

// GoString returns crypto.Redacted.
func (Entry) GoString() string { return crypto.Redacted }

// Usable reports whether the entry may be used at time now by the machine's own clock: now < fetched + ttl (MS-3).
// An expired entry is ErrExpired.
func (e *Entry) Usable(now uint64) error {
	if e.Fetched > math.MaxUint64-e.TTL {
		return ErrExpired
	}
	if now >= e.Fetched+e.TTL {
		return ErrExpired
	}
	return nil
}

// Lookup returns the secret with the given name (item title).
func (e *Entry) Lookup(name string) (Secret, bool) {
	for _, s := range e.Secrets {
		if s.Name == name {
			return s, true
		}
	}
	return Secret{}, false
}

// cacheFile is the stored form of a cache entry: the AD of 07 §6 in clear and the CAEAD.
type cacheFile struct {
	V       uint64  `cbor:"v"`
	Vault   logs.ID `cbor:"vault"`
	Fetched uint64  `cbor:"fetched"`
	TTL     uint64  `cbor:"ttl"`
	Sealed  []byte  `cbor:"sealed"`
}

type cacheAD struct {
	Machine logs.ID `cbor:"machine"`
	Vault   logs.ID `cbor:"vault"`
	Fetched uint64  `cbor:"fetched"`
	TTL     uint64  `cbor:"ttl"`
}

// cachePayload is CBOR{head, files} of 07 §6; files are the decrypted secrets of the head.
type cachePayload struct {
	Head  logs.Hash `cbor:"head"`
	Files []Secret  `cbor:"files"`
}

// cacheName returns the store file name of a vault's cache entry.
func cacheName(vault logs.ID) string { return "cache-" + hex.EncodeToString(vault[:]) }

// sealCache encrypts a cache entry as CAEAD(K_state, "secrets-cache", {machine, vault, fetched, ttl}, CBOR{head,
// files}) (MS-2).
func sealCache(key crypto.Secret, machine logs.ID, e *Entry) []byte {
	ad := must(cbor.Marshal(cacheAD{Machine: machine, Vault: e.Vault, Fetched: e.Fetched, TTL: e.TTL}))
	pt := must(cbor.Marshal(cachePayload{Head: e.Head, Files: e.Secrets}))
	ct := must(crypto.CAEADSeal(key, labelCache, ad, pt))
	return must(cbor.Marshal(cacheFile{V: formatVersion, Vault: e.Vault, Fetched: e.Fetched, TTL: e.TTL, Sealed: ct}))
}

// openCache decrypts and decodes the stored cache entry of vault. Failures are ErrState.
func openCache(key crypto.Secret, machine, vault logs.ID, b []byte) (*Entry, error) {
	if len(b) > MaxCacheFile {
		return nil, ErrState
	}
	var f cacheFile
	if err := cbor.Unmarshal(b, &f); err != nil {
		return nil, ErrState
	}
	if f.V != formatVersion {
		return nil, ErrState
	}
	if f.Vault != vault {
		return nil, ErrState
	}
	if CheckTTL(f.TTL) != nil {
		return nil, ErrState
	}
	ad := must(cbor.Marshal(cacheAD{Machine: machine, Vault: f.Vault, Fetched: f.Fetched, TTL: f.TTL}))
	pt, err := crypto.CAEADOpen(key, labelCache, ad, f.Sealed)
	if err != nil {
		return nil, ErrState
	}
	var p cachePayload
	if err := cbor.Unmarshal(pt, &p); err != nil {
		return nil, ErrState
	}
	if !sortedByItem(p.Files) {
		return nil, ErrState
	}
	return &Entry{Vault: f.Vault, Head: p.Head, Fetched: f.Fetched, TTL: f.TTL, Secrets: p.Files}, nil
}
