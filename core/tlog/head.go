package tlog

import (
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
)

// Head is a tree head (spec 20 §2.2): the server origin, the number of leaves and the root.
type Head struct {
	V      uint64 `cbor:"v"`
	Origin string `cbor:"origin"`
	Size   uint64 `cbor:"size"`
	Root   Hash   `cbor:"root"`
}

// NewHead returns the head of a tree of a server.
func NewHead(origin string, size uint64, root Hash) Head {
	return Head{V: Version, Origin: origin, Size: size, Root: root}
}

// Cosig is a witness co-signature (TL-2): the witness's bundle, the witness's time and
// Sign(witness, "tlog-cosign", CBOR({head, time})).
type Cosig struct {
	V       uint64 `cbor:"v"`
	Witness []byte `cbor:"witness"`
	Time    uint64 `cbor:"time"`
	Sig     []byte `cbor:"sig"`
}

// cosigned is the message a witness signs.
type cosigned struct {
	Head Head   `cbor:"head"`
	Time uint64 `cbor:"time"`
}

// Cosign returns the co-signature of a head by a witness key at time.
func Cosign(keys *crypto.AuthorityKeys, h Head, time uint64) Cosig {
	sig := must(keys.Sign(labelCosign, must(cbor.Marshal(cosigned{Head: h, Time: time}))))
	return Cosig{V: Version, Witness: keys.Bundle().Bytes(), Time: time, Sig: sig.Bytes()}
}

// Encode returns CBOR(Cosig).
func (c Cosig) Encode() []byte { return must(cbor.Marshal(c)) }

// DecodeCosig decodes an encoded co-signature strictly: at most MaxCosig bytes, canonical CBOR, no unknown keys,
// v = 1. The bundle and signature are checked by Verify.
func DecodeCosig(b []byte) (Cosig, error) {
	if len(b) > MaxCosig {
		return Cosig{}, ErrMalformed
	}
	var c Cosig
	if err := cbor.Unmarshal(b, &c); err != nil {
		return Cosig{}, ErrMalformed
	}
	if c.V != Version {
		return Cosig{}, ErrMalformed
	}
	return c, nil
}

// Kid returns the kid of the co-signing witness: ErrMalformed for a bundle that does not parse.
func (c Cosig) Kid() (crypto.Kid, error) {
	b, err := crypto.ParseBundle(c.Witness)
	if err != nil {
		return crypto.Kid{}, ErrMalformed
	}
	return b.Kid(), nil
}

// Verify checks the co-signature over head h: ErrMalformed for a bundle or signature that does not parse,
// ErrSignature for a signature that does not verify. It returns the witness's kid.
func (c Cosig) Verify(h Head) (crypto.Kid, error) {
	b, err := crypto.ParseBundle(c.Witness)
	if err != nil {
		return crypto.Kid{}, ErrMalformed
	}
	sig, err := crypto.ParseSignature(c.Sig)
	if err != nil {
		return crypto.Kid{}, ErrMalformed
	}
	msg := must(cbor.Marshal(cosigned{Head: h, Time: c.Time}))
	if err := crypto.Verify(b, labelCosign, msg, sig); err != nil {
		return crypto.Kid{}, ErrSignature
	}
	return b.Kid(), nil
}

// Ahead reports whether a co-signature's time lies more than MaxAhead after now, the verifier's clock in seconds
// since 1970 (TL-15): such a co-signature is refused. now is a clock reading, so now+MaxAhead does not overflow.
func Ahead(time, now uint64) bool { return time > now+MaxAhead }

// WitnessState is the only state of a witness (WI-1): the origin it watches and the newest head it co-signed.
type WitnessState struct {
	V      uint64 `cbor:"v"`
	Origin string `cbor:"origin"`
	Size   uint64 `cbor:"size"`
	Root   Hash   `cbor:"root"`
}

// NewWitnessState returns the empty state of a witness of a server origin.
func NewWitnessState(origin string) WitnessState {
	return WitnessState{V: Version, Origin: origin, Root: EmptyRoot()}
}

// Encode returns CBOR(WitnessState).
func (s WitnessState) Encode() []byte { return must(cbor.Marshal(s)) }

// DecodeWitnessState decodes a stored witness state strictly (v = 1, an empty state has the empty root).
func DecodeWitnessState(b []byte) (WitnessState, error) {
	var s WitnessState
	if err := cbor.Unmarshal(b, &s); err != nil {
		return WitnessState{}, ErrMalformed
	}
	if s.V != Version {
		return WitnessState{}, ErrMalformed
	}
	if err := emptyRoot(s.Size, s.Root); err != nil {
		return WitnessState{}, err
	}
	return s, nil
}

// emptyRoot requires the empty root for size 0.
func emptyRoot(size uint64, root Hash) error {
	if size != 0 {
		return nil
	}
	if root != EmptyRoot() {
		return ErrMalformed
	}
	return nil
}

// Advance is the witness's decision (WI-2, WI-3): it returns the state after head h, given the consistency proof
// from the state to h. A head of another origin is ErrOrigin, a smaller head ErrRollback, the same size with another
// root or a proof that does not verify ErrSplit. The same head again is accepted unchanged (a refresh, WI-2). The
// caller stores the returned state before it co-signs h.
func (s WitnessState) Advance(h Head, proof []Hash) (WitnessState, error) {
	if h.V != Version {
		return s, ErrMalformed
	}
	if h.Origin != s.Origin {
		return s, ErrOrigin
	}
	if h.Size < s.Size {
		return s, ErrRollback
	}
	if err := VerifyConsistency(s.Size, h.Size, s.Root, h.Root, proof); err != nil {
		return s, ErrSplit
	}
	return WitnessState{V: Version, Origin: s.Origin, Size: h.Size, Root: h.Root}, nil
}

// Served is a tree head as a server serves it, with the co-signatures it relays (TL-12): nothing in it is trusted.
type Served struct {
	Size   uint64
	Root   Hash
	Cosigs []ServedCosig
}

// ServedCosig is a relayed co-signature with the size and root it signs.
type ServedCosig struct {
	Size  uint64
	Root  Hash
	Cosig []byte
}
