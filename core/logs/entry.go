package logs

import (
	"bytes"
	"slices"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
)

// Format limits (LV-1, EN-6). The format versions are in version.go.
const (
	// MaxEntrySize bounds an encoded entry before it is decoded.
	MaxEntrySize = 1 << 20
	// MaxSigs bounds the number of signatures (and signers) of one entry.
	MaxSigs = 64
)

// RawCBOR carries an embedded CBOR item (an entry body) without decoding it. Bodies are decoded strictly by the
// schema of their type during replay; that step also checks their canonical encoding, which the outer decoder
// cannot do for a raw item.
type RawCBOR []byte

// MarshalCBOR returns the stored encoding.
func (r RawCBOR) MarshalCBOR() ([]byte, error) {
	if len(r) == 0 {
		return cborNull, nil
	}
	return r, nil
}

// cborNull is the encoding of an absent embedded item; it never decodes as a valid body, bundle or signature.
var cborNull = []byte{0xf6}

// UnmarshalCBOR stores a copy of the encoded item.
func (r *RawCBOR) UnmarshalCBOR(b []byte) error {
	*r = bytes.Clone(b)
	return nil
}

// Key is a key bundle embedded in an entry body (01 §7). Decoding validates it (BV-1…BV-5); a failure is
// crypto.ErrPublicKey.
type Key struct{ B *crypto.Bundle }

// KeyOf wraps a bundle.
func KeyOf(b *crypto.Bundle) Key { return Key{B: b} }

// MarshalCBOR returns the bundle's canonical encoding.
func (k Key) MarshalCBOR() ([]byte, error) {
	if k.B == nil {
		return cborNull, nil
	}
	return k.B.Bytes(), nil
}

// UnmarshalCBOR parses and validates the bundle.
func (k *Key) UnmarshalCBOR(b []byte) error {
	bu, err := crypto.ParseBundle(b)
	if err != nil {
		return err
	}
	k.B = bu
	return nil
}

// Sig is a hybrid signature container embedded in an entry (01 §6). Decoding checks SG-1.
type Sig struct{ S *crypto.Signature }

// MarshalCBOR returns the signature's canonical encoding.
func (s Sig) MarshalCBOR() ([]byte, error) {
	if s.S == nil {
		return cborNull, nil
	}
	return s.S.Bytes(), nil
}

// UnmarshalCBOR parses the signature container.
func (s *Sig) UnmarshalCBOR(b []byte) error {
	sig, err := crypto.ParseSignature(b)
	if err != nil {
		return err
	}
	s.S = sig
	return nil
}

// Signer is an element of "signers": the signing account and its account-log position (SR-2).
type Signer struct {
	Account ID     `cbor:"account"`
	Ref     LogRef `cbor:"ref"`
}

// ProposalRef is the "proposal" field of quorum entries (03 §8).
type ProposalRef struct {
	ID     ID     `cbor:"id"`
	Expiry uint64 `cbor:"expiry"`
}

// SignerSig is a signature with its signer's kid (01 §6).
type SignerSig struct {
	Kid crypto.Kid `cbor:"kid"`
	Sig Sig        `cbor:"sig"`
}

// EntryCore is the entry without its signatures (03 §1). Its canonical encoding is hashed and signed.
type EntryCore struct {
	V        uint64       `cbor:"v"`
	G        uint64       `cbor:"g"` // generation (01 §1.1): H, signatures and bundles of the entry
	Log      LogID        `cbor:"log"`
	Seq      uint64       `cbor:"seq"`
	Prev     *Hash        `cbor:"prev"` // nil (CBOR null) only for genesis
	Time     uint64       `cbor:"time"`
	Type     string       `cbor:"type"`
	Body     RawCBOR      `cbor:"body"`
	Signers  []Signer     `cbor:"signers,omitempty"`
	OrgRef   *LogRef      `cbor:"org_ref,omitempty"`
	Proposal *ProposalRef `cbor:"proposal,omitempty"`
}

// Entry is a log entry (03 §1). Decode checks its format (strict CBOR, sizes, version, bundle and signature
// containers); whether it is valid in a log is decided by replay. Hash and Core are computed from the current field
// values on every call.
type Entry struct {
	EntryCore
	Sigs []SignerSig `cbor:"sigs"`
}

// Core returns CBOR(EntryCore), the message every log signature covers.
func (e *Entry) Core() []byte { return mustMarshal(e.EntryCore) }

// Hash returns entry_hash = H(LABEL("log-entry") ‖ CBOR(EntryCore)); signatures are not hashed (review H2).
func (e *Entry) Hash() Hash { return crypto.Hash(crypto.Label("log-entry"), e.Core()) }

// Ref returns the entry's position.
func (e *Entry) Ref() LogRef { return LogRef{Seq: e.Seq, Hash: e.Hash()} }

// Encode returns the canonical CBOR encoding of the entry including its signatures.
func (e *Entry) Encode() []byte { return mustMarshal(e) }

// Decode decodes an entry strictly (format part of LV-1): size limit before allocation, the version allow-list
// before the strict decoding (EV-2: a later version may add keys, which is ErrUnsupportedVersion, not
// ErrMalformed), strict canonical CBOR (which also enforces every identifier and hash length and rejects unknown
// keys), known log kind, number of signatures, bundle and signature containers. It does not validate the entry
// against a log. A decoding failure keeps its cause in the error chain (for example crypto.ErrPublicKey for a bundle
// that fails BV-1…BV-5, crypto.ErrSignature for a bad signature container).
func Decode(b []byte) (*Entry, error) {
	if len(b) > MaxEntrySize {
		return nil, fail("LV-1", 0, ErrMalformed)
	}
	v, g, err := peekVersion(b)
	if err != nil {
		return nil, err
	}
	if err := checkAllowed(v, 0); err != nil {
		return nil, err
	}
	if err := checkGeneration(g, 0); err != nil {
		return nil, err
	}
	var e Entry
	if err := cbor.Unmarshal(b, &e); err != nil {
		return nil, &RuleError{Rule: "LV-1", Err: ErrMalformed, Cause: err}
	}
	return &e, checkFormat(&e)
}

// DecodeEntries decodes served log entries in their order (Decode).
func DecodeEntries(raw [][]byte) ([]*Entry, error) {
	out := make([]*Entry, 0, len(raw))
	for _, b := range raw {
		e, err := Decode(b)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, nil
}

// checkFormat checks the parts of LV-1 that do not depend on a log (the version was checked before decoding).
func checkFormat(e *Entry) error {
	if !validKind(e.Log.Kind) {
		return fail("LV-1", e.Seq, ErrMalformed)
	}
	if len(e.Sigs) > MaxSigs {
		return fail("LV-1", e.Seq, ErrMalformed)
	}
	if len(e.Signers) > MaxSigs {
		return fail("LV-1", e.Seq, ErrMalformed)
	}
	return nil
}

// validKind reports whether k is a log kind of v1.
func validKind(k Kind) bool {
	switch k {
	case KindAccount, KindOrg, KindVault:
		return true
	default:
		return false
	}
}

// Draft describes an unsigned entry for NewEntry.
type Draft struct {
	Log      LogID
	Seq      uint64
	Prev     *Hash
	Time     uint64
	Type     string
	Body     any // a body struct of this package (for example AddAuthorityBody)
	Signers  []Signer
	OrgRef   *LogRef
	Proposal *ProposalRef
}

// NewEntry builds an unsigned entry from a draft, with the lowest format version that defines its type and body
// (EV-1).
func NewEntry(d Draft) (*Entry, error) {
	body, err := cbor.Marshal(d.Body)
	if err != nil {
		return nil, fail("LV-3", d.Seq, ErrMalformed)
	}
	return &Entry{EntryCore: EntryCore{
		V:        entryVersion(d.Log.Kind, d.Type, body),
		G:        crypto.Generation,
		Log:      d.Log,
		Seq:      d.Seq,
		Prev:     d.Prev,
		Time:     d.Time,
		Type:     d.Type,
		Body:     body,
		Signers:  slices.Clone(d.Signers),
		OrgRef:   d.OrgRef,
		Proposal: d.Proposal,
	}}, nil
}

// SignatureLabel returns the signature label of a log kind: "log/" ‖ kind (03 §1).
func SignatureLabel(k Kind) string { return "log/" + string(k) }

// Sign returns a copy of the entry with signatures by keys over CBOR(EntryCore) under "log/<kind>" added and the
// signature list sorted by kid (LV-4). The entry hash does not change.
func (e *Entry) Sign(keys ...*crypto.AuthorityKeys) *Entry {
	core := e.Core()
	out := e.WithSigs(e.Sigs)
	for _, k := range keys {
		out.Sigs = append(out.Sigs, SignerSig{Kid: k.Kid(), Sig: Sig{S: mustSign(k, SignatureLabel(e.Log.Kind), core)}})
	}
	sortSigs(out.Sigs)
	return out
}

// WithSigs returns a copy of the entry with exactly the given signatures in the given order (quorum collection,
// tests of LV-4…LV-6).
func (e *Entry) WithSigs(sigs []SignerSig) *Entry {
	out := *e
	out.Sigs = slices.Clone(sigs)
	return &out
}

// sortSigs sorts signatures by kid.
func sortSigs(s []SignerSig) {
	slices.SortFunc(s, func(a, b SignerSig) int { return bytes.Compare(a.Kid[:], b.Kid[:]) })
}

// decodeBody decodes a body strictly into v (LV-3). A bundle that fails validation keeps crypto.ErrPublicKey in the
// error chain.
func decodeBody(e *Entry, v any) error {
	if err := cbor.Unmarshal(e.Body, v); err != nil {
		return &RuleError{Rule: "LV-3", Seq: e.Seq, Err: ErrMalformed, Cause: err}
	}
	return nil
}

// CheckedBody decodes the body of an entry (or proposal) that a log or CheckProposal accepted before, which includes
// that it decodes into T (LV-3). A failure is a violated invariant and stops the process, as a zero body would turn
// into a wrong decision (a principal without a name, an anchor without a release list). A body from outside that
// nothing validated yet must not come here: use the error of the decoder.
func CheckedBody[T any](body RawCBOR) T {
	var b T
	if err := cbor.Unmarshal(body, &b); err != nil {
		panic("logs: internal invariant violated: a validated body does not decode")
	}
	return b
}

// mustMarshal encodes values built by this package that always encode.
func mustMarshal(v any) []byte {
	b, err := cbor.Marshal(v)
	if err != nil {
		panic("logs: internal encoding invariant violated")
	}
	return b
}

// mustSign signs with a valid label; crypto only fails on invalid labels.
func mustSign(k *crypto.AuthorityKeys, label string, msg []byte) *crypto.Signature {
	s, err := k.Sign(label, msg)
	if err != nil {
		panic("logs: internal signing invariant violated")
	}
	return s
}
