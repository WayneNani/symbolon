package items

import (
	"bytes"
	"fmt"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
)

// Labels (spec 01 §13).
const (
	labelItem = "item"
	labelIK   = "ik"
)

// Size limits of revisions.
const (
	// MaxBlobSize bounds an encoded blob before it is decoded: the padded plaintext, CAEAD overhead, header,
	// wrapped key and signature.
	MaxBlobSize = MaxPadded + 16<<10
	// wrappedKeySize is the size of a wrapped 32-byte key.
	wrappedKeySize = crypto.KeySize + crypto.Overhead
)

// Header is the associated data of a revision (spec 04 §1). It binds the ciphertext to its vault, item, revision,
// predecessor, epoch, item key and to the vault-log and account-log positions its author wrote against (IT-1, H1,
// HI-1). Prev is nil exactly for rev 0, otherwise the blob hash of revision rev − 1.
type Header struct {
	V        uint64 `cbor:"v"`
	Vault    ID     `cbor:"vault"`
	Item     ID     `cbor:"item"`
	Rev      uint64 `cbor:"rev"`
	Prev     *Hash  `cbor:"prev"`
	Epoch    uint64 `cbor:"epoch"`
	IKKid    ID     `cbor:"ik_kid"`
	VaultLog LogRef `cbor:"vault_log"`
	Author   Author `cbor:"author"`
}

// chained reports whether prev is null exactly for rev 0 (HI-1).
func (h *Header) chained() bool { return (h.Rev == 0) == (h.Prev == nil) }

// sigWire is the CBOR form of a hybrid signature inside blobs and heads (spec 01 §6).
type sigWire struct {
	G  uint64 `cbor:"g"`
	Ed []byte `cbor:"ed"`
	ML []byte `cbor:"ml"`
}

// parseSig converts a decoded signature map into a crypto.Signature (SG-1).
func parseSig(w sigWire) (*crypto.Signature, error) {
	s, err := crypto.SignatureFromParts(w.G, w.Ed, w.ML)
	if err != nil {
		return nil, integrity(err)
	}
	return s, nil
}

// toSigWire converts a signature into its CBOR map form.
func toSigWire(s *crypto.Signature) sigWire {
	var w sigWire
	must(0, cbor.Unmarshal(s.Bytes(), &w))
	return w
}

// blobWire is the CBOR form of an item blob.
type blobWire struct {
	Header    Header  `cbor:"header"`
	WrappedIK []byte  `cbor:"wrapped_ik"`
	Body      []byte  `cbor:"body"`
	Sig       sigWire `cbor:"sig"`
}

var blobKeys = []string{"header", "wrapped_ik", "body", "sig"}

// ikAD is the associated data of the IK wrap (spec 02 §11, wrap/ik).
type ikAD struct {
	Vault ID     `cbor:"vault"`
	Item  ID     `cbor:"item"`
	Rev   uint64 `cbor:"rev"`
	Epoch uint64 `cbor:"epoch"`
	IKKid ID     `cbor:"ik_kid"`
}

// itemSigMsg is the message the author signs (spec 04 §1).
type itemSigMsg struct {
	Header    Header `cbor:"header"`
	WrappedIK Hash   `cbor:"wrapped_ik"`
	Body      Hash   `cbor:"body"`
}

// Blob is a structurally decoded item blob. Its signature, wrap and body have not been checked; use Reader.Open.
type Blob struct {
	Header    Header
	Hash      Hash // blob_hash = H(CBOR(Blob))
	wrappedIK []byte
	body      []byte
	sig       *crypto.Signature
}

// DecodeBlob decodes an item blob strictly (size limit, shape, canonical CBOR, HI-1 shape of prev, signature
// sizes). A blob in another format (other version, without an item key) is ErrUnknownFormat; a damaged v1 blob is
// ErrIntegrity.
func DecodeBlob(b []byte) (*Blob, error) {
	if len(b) > MaxBlobSize {
		return nil, ErrIntegrity
	}
	if err := checkShape(b, blobKeys, "header"); err != nil {
		return nil, err
	}
	var w blobWire
	if err := cbor.Unmarshal(b, &w); err != nil {
		return nil, ErrIntegrity
	}
	if !w.Header.chained() {
		return nil, ErrIntegrity
	}
	sig, err := parseSig(w.Sig)
	if err != nil {
		return nil, err
	}
	return &Blob{Header: w.Header, Hash: hash(b), wrappedIK: w.WrappedIK, body: w.Body, sig: sig}, nil
}

// signedMessage returns the encoded message of the item signature.
func (b *Blob) signedMessage() []byte {
	return must(cbor.Marshal(itemSigMsg{Header: b.Header, WrappedIK: hash(b.wrappedIK), Body: hash(b.body)}))
}

// ikAD returns the encoded wrap AD for this header.
func (h *Header) ikAD() []byte {
	return must(cbor.Marshal(ikAD{Vault: h.Vault, Item: h.Item, Rev: h.Rev, Epoch: h.Epoch, IKKid: h.IKKid}))
}

// Revision is an opened, verified revision. It keeps the item key for its attachments.
type Revision struct {
	Header Header
	Hash   Hash
	plain  []byte
	ik     crypto.Secret
}

// Triple returns the head triple of the revision.
func (r *Revision) Triple() Triple {
	return Triple{Item: r.Header.Item, Rev: r.Header.Rev, Blob: r.Hash}
}

// IsTombstone reports whether the revision is a tombstone (IT-7); a plaintext outside the item schema is not.
func (r *Revision) IsTombstone() bool {
	p, err := r.Plain()
	if err != nil {
		return false
	}
	return p.IsTombstone()
}

// Predecessor names the revision before r (HI-1), or false if the history ends at r: at revision 0 and at a tombstone,
// which has no history (IT-7, TR-5).
func (r *Revision) Predecessor() (Triple, bool) {
	if r.Header.Prev == nil || r.IsTombstone() {
		return Triple{}, false
	}
	return Triple{Item: r.Header.Item, Rev: r.Header.Rev - 1, Blob: *r.Header.Prev}, true
}

// Plain parses the authenticated plaintext (ParsePlain). A schema mismatch is ErrUnknownFormat; the revision itself
// stays valid and is shown as an unsupported item (IT-9).
func (r *Revision) Plain() (*Plain, error) { return ParsePlain(r.plain) }

// CheckedBy reports whether account wrote or checked the title and the values of r (IT-18).
func (r *Revision) CheckedBy(account ID) bool {
	p, _ := r.Plain()
	return r.Header.Author.Account == account && (p == nil || !p.Unchecked)
}

// SameContent reports whether r and o hold the same plaintext, byte for byte but for the mark of IT-18 (04 MV-4); nil is a
// revision that did not open.
func (r *Revision) SameContent(o *Revision) bool {
	return o != nil && bytes.Equal(r.unmarked(), o.unmarked())
}

// unmarked returns the plaintext without the mark of IT-18. It parses only what can have one.
func (r *Revision) unmarked() []byte {
	if !bytes.Contains(r.plain, []byte("unchecked")) {
		return r.plain
	}
	p, err := r.Plain()
	if err != nil {
		return r.plain
	}
	p.Unchecked = false
	return must(cbor.Marshal(p))
}

// Open verifies and decrypts the blob that the triple t of vault names (IT-1…IT-4, IT-6). t comes from an accepted head
// or a verified successor (HI-1): nothing else says that the revision is part of the vault, so there is no way to open a
// blob without it. It checks, in this order: the hash, format and structure,
// the vault, the vault-log position and the author's write right and identity, the signature, the epoch at the
// vault-log position (ErrEpoch, so ErrEpoch always concerns an authentic revision), the IK wrap, the body and the
// padding. ik_kid uniqueness (IT-5) and the anchoring rule AN-1 are checked by VaultState, which sees all
// revisions and heads of a vault; Open alone accepts a revision whose author identity has since been superseded.
func (r *Reader) Open(vault ID, t Triple, blob []byte) (*Revision, error) {
	o := r.openAll(vault, []Triple{t}, [][]byte{blob}, false)[0]
	return o.Rev, o.Err
}

// Opened is the revision of a triple, or why it does not open.
type Opened struct {
	Rev *Revision
	Err error
}

// OpenAccepted is Open for the blobs of triples that a VaultState accepted, in their order, on all cores. Each signature was
// verified when its triple was accepted, and the hash in the triple still names the same bytes: only the signature is not
// verified again.
func (r *Reader) OpenAccepted(vault ID, ts []Triple, blobs [][]byte) []Opened {
	return r.openAll(vault, ts, blobs, true)
}

func (r *Reader) openAll(vault ID, ts []Triple, blobs [][]byte, known bool) []Opened {
	checks := make([]*blobCheck, len(ts))
	for i, t := range ts {
		checks[i] = &blobCheck{vault: vault, raw: blobs[i], want: t.Blob, known: known}
	}
	runChecks(r, checks)
	out := make([]Opened, len(ts))
	for i, t := range ts {
		c := checks[i]
		switch {
		case c.err != nil:
			out[i].Err = c.err
		case c.rev.Triple() != t:
			out[i].Err = ErrIntegrity
		default:
			out[i].Rev = c.rev
		}
	}
	return out
}

// key returns the vault key of a revision after the check of its epoch (IT-6).
func (r *Reader) key(h *Header) (crypto.Secret, error) {
	epoch, err := r.Authority.VaultEpoch(h.Vault, h.VaultLog)
	if err != nil {
		return nil, fmt.Errorf("items: vault log: %w", err)
	}
	if h.Epoch != epoch {
		return nil, ErrEpoch
	}
	tk, err := r.Keys.TK(h.Vault, h.Epoch)
	if err != nil {
		return nil, fmt.Errorf("items: vault key: %w", err)
	}
	return tk, nil
}

// RevisionKey is the fresh item key and ik_kid of one revision (IT-5, IK-1), bound to vault, item, revision and
// predecessor (HI-1). It seals the revision's attachments and then the revision itself, exactly once.
type RevisionKey struct {
	vault, item ID
	rev         uint64
	prev        *Hash
	ik          crypto.Secret
	kid         ID
	used        bool
}

// NewRevisionKey creates a fresh random IK and ik_kid for revision rev of item in vault. prev is the blob hash of
// revision rev − 1 and nil for rev 0 (HI-1); Seal rejects any other combination. Writers usually take both from
// their accepted head with VaultState.NextRevisionKey.
func NewRevisionKey(vault, item ID, rev uint64, prev *Hash) *RevisionKey {
	var p *Hash
	if prev != nil {
		c := *prev
		p = &c
	}
	return &RevisionKey{vault: vault, item: item, rev: rev, prev: p, ik: randomKey(), kid: randomID()}
}

// Rev returns the revision number the key seals.
func (k *RevisionKey) Rev() uint64 { return k.rev }

// Item returns the item the key seals a revision of.
func (k *RevisionKey) Item() ID { return k.item }

// Kid returns the ik_kid.
func (k *RevisionKey) Kid() ID { return k.kid }

// SealParams are the header values of a new revision. Vault, item and revision come from the RevisionKey.
type SealParams struct {
	Epoch    uint64 // current epoch at VaultLog (IT-6, VL-8)
	VaultLog LogRef // the vault-log position the author writes against (IT-4)
	Author   Author // the author's account and account-log position (IT-3)
}

// Sealed is an encoded revision ready for upload.
type Sealed struct {
	Header Header
	Hash   Hash
	Bytes  []byte
}

// Triple returns the head triple of the sealed revision.
func (s *Sealed) Triple() Triple { return Triple{Item: s.Header.Item, Rev: s.Header.Rev, Blob: s.Hash} }

// Seal encrypts plain as the revision of key under tk and signs it with the author's identity. It validates the
// plaintext against the item schema, checks that every attachment key opens under this revision's context and that
// the key's predecessor is null exactly for rev 0 (HI-1), and consumes key. Invalid input is ErrInvalid.
func Seal(key *RevisionKey, tk crypto.Secret, identity *crypto.AuthorityKeys, p SealParams, plain *Plain) (*Sealed, error) {
	if key.used {
		return nil, ErrInvalid
	}
	h := Header{V: formatVersion, Vault: key.vault, Item: key.item, Rev: key.rev, Prev: key.prev, Epoch: p.Epoch,
		IKKid: key.kid, VaultLog: p.VaultLog, Author: p.Author}
	if !h.chained() {
		return nil, ErrInvalid
	}
	enc, err := plain.encode()
	if err != nil {
		return nil, err
	}
	padded, err := Pad(enc)
	if err != nil {
		return nil, err
	}
	for i := range plain.Attachments {
		if _, err := key.attachmentKey(&plain.Attachments[i]); err != nil {
			return nil, ErrInvalid
		}
	}
	wrapped, err := crypto.Wrap(tk, labelIK, h.ikAD(), key.ik)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	b := &Blob{Header: h, wrappedIK: wrapped,
		body: must(crypto.CAEADSeal(key.ik, labelItem, must(cbor.Marshal(h)), padded))}
	b.sig = must(identity.Sign(labelItem, b.signedMessage()))
	out := must(cbor.Marshal(blobWire{Header: h, WrappedIK: b.wrappedIK, Body: b.body, Sig: toSigWire(b.sig)}))
	key.used = true
	return &Sealed{Header: h, Hash: hash(out), Bytes: out}, nil
}
