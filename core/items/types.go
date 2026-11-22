package items

import (
	"crypto/rand"
	"fmt"

	"github.com/WayneNani/symbolon/core/crypto"
)

// IDSize is the size of random identifiers (vaults, items, accounts, attachments, ik_kid).
const IDSize = 16

// ID is a random 16-byte identifier (spec 02 §2).
type ID [IDSize]byte

// Hash is a 32-byte SHA-256 value (entry hashes, blob hashes, head hashes).
type Hash [crypto.HashSize]byte

// LogRef is a log position: the entry hash at seq (spec 02 §2).
type LogRef struct {
	Seq  uint64 `cbor:"seq"`
	Hash Hash   `cbor:"hash"`
}

// Author names the writer of a revision or head: the account and the account-log position whose identity signed
// (spec 04 §1, SR-2).
type Author struct {
	Account ID     `cbor:"account"`
	Ref     LogRef `cbor:"ref"`
}

// formatVersion is the only format version of blobs and heads this client accepts (v: 1).
const formatVersion = 1

// invariantPanic is the panic value of must. A panic means a bug in this package, never bad input.
const invariantPanic = "items: internal invariant violated"

// must unwraps results that can only fail on programming errors (encoding fixed-shape structures, CAEAD with a key
// and label this package controls). It panics if err is non-nil; untrusted input never reaches such a call.
func must[T any](v T, err error) T {
	if err != nil {
		panic(invariantPanic)
	}
	return v
}

// randomID returns a fresh random identifier. crypto/rand.Read never fails (Go ≥ 1.24).
func randomID() ID {
	var id ID
	_, _ = rand.Read(id[:])
	return id
}

// randomKey returns a fresh random 32-byte key.
func randomKey() crypto.Secret {
	k := make(crypto.Secret, crypto.KeySize)
	_, _ = rand.Read(k)
	return k
}

// hash returns H(parts…) as a Hash.
func hash(parts ...[]byte) Hash { return Hash(crypto.Hash(parts...)) }

// redacted is embedded in every type that holds item content; it makes fmt print crypto.Redacted.
type redacted struct{}

// String returns crypto.Redacted.
func (redacted) String() string { return crypto.Redacted }

// GoString returns crypto.Redacted.
func (redacted) GoString() string { return crypto.Redacted }

// Format writes crypto.Redacted for every verb.
func (redacted) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(crypto.Redacted)) }

// integrity wraps a lower-layer error (crypto.ErrAuth, crypto.ErrSignature) together with ErrIntegrity.
func integrity(err error) error { return fmt.Errorf("%w: %w", ErrIntegrity, err) }
