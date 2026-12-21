package logs

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"

	"github.com/WayneNani/symbolon/core/crypto"
)

// Sizes of identifiers (spec/README.md "Conventions").
const (
	// IDSize is the size of random identifiers (accounts, vaults, orgs, authorities, …).
	IDSize = 16
	// HashSize is the size of entry hashes and hash references.
	HashSize = crypto.HashSize
)

// ID is a random 16-byte identifier.
type ID [IDSize]byte

// String returns the lowercase hex encoding.
func (i ID) String() string { return hex.EncodeToString(i[:]) }

// NewID returns a fresh random identifier.
func NewID() ID {
	var i ID
	_, _ = rand.Read(i[:]) // crypto/rand.Read never returns an error (Go ≥ 1.24)
	return i
}

// Hash is a 32-byte hash (entry hashes, references to stored blobs, commitments).
type Hash [HashSize]byte

// String returns the lowercase hex encoding.
func (h Hash) String() string { return hex.EncodeToString(h[:]) }

// HashOf returns H(b), the reference of a stored blob (03 §4.2: hashes in bodies are H(bytes)).
func HashOf(b []byte) Hash { return crypto.Hash(b) }

// LogRef is a log position: the entry hash at seq (02 §2).
type LogRef struct {
	Seq  uint64 `cbor:"seq"`
	Hash Hash   `cbor:"hash"`
}

// AccountRef identifies an account towards other users by its id and genesis kid (02 §2).
type AccountRef struct {
	Account ID         `cbor:"account"`
	Genesis crypto.Kid `cbor:"genesis"`
}

// OrgRef identifies an organisation by its id and the hash of its genesis entry (02 §2).
type OrgRef struct {
	Org     ID   `cbor:"org"`
	Genesis Hash `cbor:"genesis"`
}

// Kind is the kind of a log.
type Kind string

// Log kinds (03 §1).
const (
	KindAccount Kind = "account"
	KindOrg     Kind = "org"
	KindVault   Kind = "vault"
)

// LogID names a log: its kind and the id of the account, org or vault.
type LogID struct {
	Kind Kind `cbor:"kind"`
	ID   ID   `cbor:"id"`
}

// SameCommit compares two key commitments (ak_commit, tk_commit) in constant time (docs/engineering.md: commitments
// are compared with crypto/subtle).
func SameCommit(a, b Hash) bool { return crypto.EqualMAC(a[:], b[:]) == nil }

// AKCommit returns ak_commit_e = H(LABEL("ak-commit") ‖ account ‖ u64be(e) ‖ AK_e) (AK-2).
func AKCommit(account ID, epoch uint64, ak crypto.Secret) Hash {
	return crypto.Hash(crypto.Label("ak-commit"), account[:], binary.BigEndian.AppendUint64(nil, epoch), ak)
}

// TKCommit returns tk_commit = H(LABEL("tk-commit") ‖ vault ‖ u64be(epoch) ‖ TK) (TK-1).
func TKCommit(vault ID, epoch uint64, tk crypto.Secret) Hash {
	return crypto.Hash(crypto.Label("tk-commit"), vault[:], binary.BigEndian.AppendUint64(nil, epoch), tk)
}

// kidLess orders kids bytewise.
func kidLess(a, b crypto.Kid) bool { return bytes.Compare(a[:], b[:]) < 0 }

// idLess orders ids bytewise.
func idLess(a, b ID) bool { return bytes.Compare(a[:], b[:]) < 0 }
