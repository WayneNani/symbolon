package items

import (
	"bytes"
	"fmt"
	"slices"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
)

// Labels and limits of vault heads (spec 04 §2).
const (
	labelHead  = "vault-head"
	labelItems = "vault-items"
	// MaxHeadSize bounds an encoded signed head before it is decoded.
	MaxHeadSize = 8 << 10
	// MaxItems bounds the number of items of a vault: the flat hash list is one CBOR array (EN-6).
	MaxItems = 65536
)

// Triple is one element of the flat item hash: an item, its latest revision and that revision's blob hash.
type Triple struct {
	_    struct{} `cbor:",toarray"`
	Item ID
	Rev  uint64
	Blob Hash
}

// Head is a vault head (spec 04 §2). Prev is nil exactly for the first head (seq 0, HD-1).
type Head struct {
	V        uint64 `cbor:"v"`
	Vault    ID     `cbor:"vault"`
	Seq      uint64 `cbor:"seq"`
	Prev     *Hash  `cbor:"prev"`
	VaultLog LogRef `cbor:"vault_log"`
	Author   Author `cbor:"author"`
	Items    Hash   `cbor:"items"`
}

// Hash returns head_hash = H(LABEL("vault-head") ‖ CBOR(Head)).
func (h *Head) Hash() Hash { return hash(crypto.Label(labelHead), must(cbor.Marshal(h))) }

// signedHeadWire is the CBOR form of a signed head.
type signedHeadWire struct {
	Head Head    `cbor:"head"`
	Sig  sigWire `cbor:"sig"`
}

var signedHeadKeys = []string{"head", "sig"}

// SignedHead is a structurally decoded signed head. Its signature has not been checked.
type SignedHead struct {
	Head     Head
	HeadHash Hash
	sig      *crypto.Signature
}

// DecodeSignedHead decodes a signed head strictly (size limit, shape, canonical CBOR, HD-1 shape: prev is null
// exactly when seq is 0, signature sizes). Another format is ErrUnknownFormat, a damaged v1 head ErrIntegrity.
func DecodeSignedHead(b []byte) (*SignedHead, error) {
	if len(b) > MaxHeadSize {
		return nil, ErrIntegrity
	}
	if err := checkShape(b, signedHeadKeys, "head"); err != nil {
		return nil, err
	}
	var w signedHeadWire
	if err := cbor.Unmarshal(b, &w); err != nil {
		return nil, ErrIntegrity
	}
	if (w.Head.Seq == 0) != (w.Head.Prev == nil) {
		return nil, ErrIntegrity
	}
	sig, err := parseSig(w.Sig)
	if err != nil {
		return nil, err
	}
	return &SignedHead{Head: w.Head, HeadHash: w.Head.Hash(), sig: sig}, nil
}

// ref returns the number and the hash of the head.
func (h *SignedHead) ref() HeadRef { return HeadRef{Seq: h.Head.Seq, Hash: h.HeadHash} }

// author checks the author's write right (HD-3) and returns the identity that must have signed the head.
func (h *SignedHead) author(auth WriteAuthority) (Identity, error) {
	identity, err := auth.Writer(h.Head.Vault, h.Head.VaultLog, h.Head.Author)
	if err != nil {
		return Identity{}, fmt.Errorf("items: head author: %w", err)
	}
	return identity, nil
}

// checkSignature checks the head signature by identity.
func (h *SignedHead) checkSignature(identity Identity) error {
	if err := crypto.Verify(identity.Bundle, labelHead, must(cbor.Marshal(h.Head)), h.sig); err != nil {
		return integrity(err)
	}
	return nil
}

// Verify checks a head as every reader of the vault does before it accepts it (HD-3): the author's write right at the
// head's position and the signature by the author's identity. A client checks its own head with it before the upload.
func (h *SignedHead) Verify(auth WriteAuthority) error {
	identity, err := h.author(auth)
	if err != nil {
		return err
	}
	return h.checkSignature(identity)
}

// ItemsHash returns the flat hash H(LABEL("vault-items") ‖ CBOR([[item, rev, blob_hash], …])) over the triples
// sorted by item id. An empty vault hashes CBOR([]).
func ItemsHash(triples []Triple) Hash {
	return hashSorted(slices.SortedFunc(slices.Values(triples), func(a, b Triple) int { return compareIDs(a.Item, b.Item) }))
}

// hashSorted is ItemsHash of triples that are sorted already.
func hashSorted(sorted []Triple) Hash {
	if sorted == nil {
		sorted = []Triple{}
	}
	return hash(crypto.Label(labelItems), must(cbor.Marshal(sorted)))
}

func compareIDs(a, b ID) int { return bytes.Compare(a[:], b[:]) }
