package logs

import (
	"bytes"

	"github.com/WayneNani/symbolon/core/cbor"
)

// HeadRef names a head of a vault's head chain (03 §5.1): its number and its head_hash (04 §2), the hash in the head's
// own generation (01 GN-4).
type HeadRef struct {
	Seq  uint64 `cbor:"seq"`
	Hash Hash   `cbor:"hash"`
}

// HeadBinding is the field head of a vault-log entry (03 §5.1, VL-11). It has three states, which a pointer cannot tell
// apart in canonical CBOR: absent (the zero value; the field needs the option omitzero), the empty chain (null: the
// vault has no head, never "the signer knows none"), or a head. Values are comparable with ==.
type HeadBinding struct {
	state headState
	ref   HeadRef // set only in state headNamed
}

type headState uint8

const (
	headAbsent headState = iota
	headNone
	headNamed
)

// NoHead returns the binding to the empty chain (null).
func NoHead() HeadBinding { return HeadBinding{state: headNone} }

// BindHead returns the binding to a head.
func BindHead(r HeadRef) HeadBinding { return HeadBinding{state: headNamed, ref: r} }

// IsZero reports whether the field is absent.
func (h HeadBinding) IsZero() bool { return h.state == headAbsent }

// Head returns the named head, and false if the field is absent (IsZero) or names the empty chain.
func (h HeadBinding) Head() (HeadRef, bool) { return h.ref, h.state == headNamed }

// MarshalCBOR returns null for the empty chain or the encoding of the named head. An absent field has no encoding: it
// is ErrMalformed, so that a struct without omitzero cannot turn it into "the chain is empty".
func (h HeadBinding) MarshalCBOR() ([]byte, error) {
	switch h.state {
	case headNone:
		return cborNull, nil
	case headNamed:
		return cbor.Marshal(h.ref)
	default:
		return nil, ErrMalformed
	}
}

// UnmarshalCBOR reads null or a HeadRef strictly: both keys, no others, canonical.
func (h *HeadBinding) UnmarshalCBOR(b []byte) error {
	if bytes.Equal(b, cborNull) {
		*h = NoHead()
		return nil
	}
	var r HeadRef
	if err := cbor.Unmarshal(b, &r); err != nil {
		return err
	}
	*h = BindHead(r)
	return nil
}
