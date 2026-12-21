package tlog

import (
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
)

// Format constants (spec 20 §2, §7).
const (
	// Version is the only version of leaves, tree heads and co-signatures.
	Version = 1
	// MaxLeaf bounds an encoded leaf; MaxCosig an encoded co-signature.
	MaxLeaf  = 128
	MaxCosig = 16 << 10
	// LeavesPage is the most leaves one request returns (TL-13).
	LeavesPage = 1024
	// MaxWitnesses bounds the witnesses of a client or a server (TL-5, TL-14).
	MaxWitnesses = 8
	// MaxAhead is how far a co-signature's time may lie after the clock of the party that verifies it (TL-15), in
	// seconds.
	MaxAhead = 600
	// AccountSize is the size of an account id.
	AccountSize = 16
)

// Labels (spec 01 §13).
const (
	labelLeaf    = "tlog-leaf"
	labelAccount = "tlog-account"
	labelCosign  = "tlog-cosign"
)

// Leaf is one logged account-log entry (TL-1): the account's tag, the entry's position and its entry hash.
type Leaf struct {
	V       uint64 `cbor:"v"`
	Account Hash   `cbor:"account"`
	Seq     uint64 `cbor:"seq"`
	Entry   Hash   `cbor:"entry"`
}

// Tag returns tag(a) = H(LABEL("tlog-account") ‖ a) of an account id (TL-1a).
func Tag(account [AccountSize]byte) Hash { return crypto.Hash(crypto.Label(labelAccount), account[:]) }

// NewLeaf returns the leaf of the entry at seq with entry hash entry of an account log.
func NewLeaf(account [AccountSize]byte, seq uint64, entry Hash) Leaf {
	return Leaf{V: Version, Account: Tag(account), Seq: seq, Entry: entry}
}

// Encode returns CBOR(Leaf).
func (l Leaf) Encode() []byte { return must(cbor.Marshal(l)) }

// Input returns leaf_input = LABEL("tlog-leaf") ‖ CBOR(Leaf).
func (l Leaf) Input() []byte { return append(crypto.Label(labelLeaf), l.Encode()...) }

// Hash returns the leaf hash SHA-256(0x00 ‖ leaf_input).
func (l Leaf) Hash() Hash { return LeafHash(l.Input()) }

// DecodeLeaf decodes an encoded leaf strictly: at most MaxLeaf bytes, canonical CBOR, no unknown keys, v = 1.
func DecodeLeaf(b []byte) (Leaf, error) {
	if len(b) > MaxLeaf {
		return Leaf{}, ErrMalformed
	}
	var l Leaf
	if err := cbor.Unmarshal(b, &l); err != nil {
		return Leaf{}, ErrMalformed
	}
	if l.V != Version {
		return Leaf{}, ErrMalformed
	}
	return l, nil
}

// must panics on an encoding error, which cannot happen for the fixed structures of this package.
func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
