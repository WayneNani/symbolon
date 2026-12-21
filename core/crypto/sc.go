package crypto

import (
	"bytes"

	"github.com/WayneNani/symbolon/core/cbor"
)

// Signcryption limits (A8).
const (
	// MaxSCContext is the largest ctx (canonical CBOR of the context map) SCSeal accepts.
	MaxSCContext = 4096
	// MaxSCPayload is the largest payload SCSeal accepts.
	MaxSCPayload = 256 << 10
	// MaxEnvelopeSize bounds an envelope before it is decoded.
	MaxEnvelopeSize = MaxSCPayload + MaxSCContext + 16<<10
)

// scSigned is the structure the sender signs under label "sc": {ctx, sender, recipient, payload_hash}.
type scSigned struct {
	Ctx         []byte `cbor:"ctx"`
	Sender      []byte `cbor:"sender"`
	Recipient   []byte `cbor:"recipient"`
	PayloadHash []byte `cbor:"payload_hash"`
}

// scInfo is hashed into the HPKE info: {ctx, sender, recipient}.
type scInfo struct {
	Ctx       []byte `cbor:"ctx"`
	Sender    []byte `cbor:"sender"`
	Recipient []byte `cbor:"recipient"`
}

// scPlain is the HPKE plaintext: {payload, sig}.
type scPlain struct {
	Payload []byte  `cbor:"payload"`
	Sig     sigWire `cbor:"sig"`
}

// envelopeWire is the signcrypted envelope: {g, sender, recipient, ctx, enc, ct}.
type envelopeWire struct {
	G         uint64 `cbor:"g"`
	Sender    []byte `cbor:"sender"`
	Recipient []byte `cbor:"recipient"`
	Ctx       []byte `cbor:"ctx"`
	Enc       []byte `cbor:"enc"`
	Ct        []byte `cbor:"ct"`
}

// SCSeal signcrypts payload from sender to recipient (A8). ctx is the canonical CBOR encoding of the context map
// (for example {op: "ak", account, entry}, spec 02 §10) and must not be empty; it is carried in clear, bound into the signature, the HPKE
// info and the HPKE aad. The sender signs {ctx, sender, recipient, payload_hash}, which names the recipient and so
// prevents surreptitious forwarding; the HPKE info names the sender. The envelope has the generation of the
// recipient's bundle (GN-3).
func SCSeal(sender *AuthorityKeys, recipient *Bundle, ctx, payload []byte) ([]byte, error) {
	if len(ctx) == 0 {
		return nil, ErrMalformed
	}
	if len(ctx) > MaxSCContext {
		return nil, ErrTooLarge
	}
	if len(payload) > MaxSCPayload {
		return nil, ErrTooLarge
	}
	payload = append([]byte{}, payload...) // never nil: nil would encode as CBOR null instead of a byte string
	sk, rk := sender.Kid(), recipient.Kid()
	ph := Hash(payload)
	signed := must(cbor.Marshal(scSigned{Ctx: ctx, Sender: sk[:], Recipient: rk[:], PayloadHash: ph[:]}))
	sig := must(sender.Sign(labelSC, signed))
	pt := must(cbor.Marshal(scPlain{Payload: payload, Sig: sig.wire()}))
	s := recipient.s
	enc, ct := hpkeSeal(s, recipient.kem, scHPKEInfo(s, ctx, sk[:], rk[:]), scHPKEAAD(ctx), pt)
	return must(cbor.Marshal(envelopeWire{G: uint64(s.g), Sender: sk[:], Recipient: rk[:], Ctx: ctx, Enc: enc,
		Ct: ct})), nil
}

// SCOpen opens an envelope addressed to recipient (SC-1 to SC-5). It checks that the envelope has the generation of
// the recipient's bundle (ErrGeneration for a generation this package does not implement), names the recipient's
// kid, the kid of the bundle the caller expects as sender and exactly the ctx the caller expects (canonical CBOR of
// the expected context map), then decrypts and verifies the sender's signature. It returns the payload. The caller
// MUST afterwards check that the sender was authorised for ctx according to the relevant log (SC-6).
func SCOpen(recipient *AuthorityKeys, sender *Bundle, expectedCtx, envelope []byte) (Secret, error) {
	if len(envelope) > MaxEnvelopeSize {
		return nil, ErrTooLarge
	}
	var e envelopeWire
	if err := cbor.Unmarshal(envelope, &e); err != nil {
		return nil, ErrMalformed
	}
	if len(e.Ctx) > MaxSCContext {
		return nil, ErrMalformed
	}
	if err := CheckGeneration(e.G); err != nil {
		return nil, err
	}
	rk, sk := recipient.Kid(), sender.Kid()
	rs := recipient.bundle.s
	if e.G != uint64(rs.g) {
		return nil, ErrWrongRecipient
	}
	if !bytes.Equal(e.Recipient, rk[:]) {
		return nil, ErrWrongRecipient
	}
	if !bytes.Equal(e.Sender, sk[:]) {
		return nil, ErrWrongSender
	}
	if !bytes.Equal(e.Ctx, expectedCtx) {
		return nil, ErrWrongContext
	}
	raw, err := hpkeOpen(rs, recipient.kem, e.Enc, scHPKEInfo(rs, e.Ctx, sk[:], rk[:]), scHPKEAAD(e.Ctx), e.Ct)
	if err != nil {
		return nil, err
	}
	defer clear(raw) // the plaintext may carry an AK or TKs; the payload returned is a copy (01 §2)
	var p scPlain
	if err := cbor.Unmarshal(raw, &p); err != nil {
		return nil, ErrMalformed
	}
	if len(p.Payload) > MaxSCPayload {
		return nil, ErrMalformed
	}
	sig, err := sigFromWire(p.Sig)
	if err != nil {
		return nil, err
	}
	ph := Hash(p.Payload)
	signed := must(cbor.Marshal(scSigned{Ctx: e.Ctx, Sender: sk[:], Recipient: rk[:], PayloadHash: ph[:]}))
	if err := Verify(sender, labelSC, signed, sig); err != nil {
		return nil, err
	}
	return p.Payload, nil
}

// scHPKEInfo returns info = LABEL_g("sc") ‖ g ‖ H(CBOR{ctx, sender, recipient}), g the recipient's generation
// (GN-2).
func scHPKEInfo(s *suite, ctx, sender, recipient []byte) []byte {
	h := Hash(must(cbor.Marshal(scInfo{Ctx: ctx, Sender: sender, Recipient: recipient})))
	return append(append(s.label(labelSC), s.g), h[:]...)
}

// scHPKEAAD returns aad = H(ctx), where ctx already is the canonical CBOR encoding of the context map.
func scHPKEAAD(ctx []byte) []byte {
	h := Hash(ctx)
	return h[:]
}

// EnvelopeHeader returns the sender and recipient kids and the ctx an envelope carries in clear, without opening it.
// An envelope of a generation this package does not implement is ErrGeneration.
// They are authenticated only where the envelope's bytes are (for example inside another signed structure; 23
// AG-17): a holder that is not the recipient learns whom it is addressed to and in which context.
func EnvelopeHeader(envelope []byte) (sender, recipient Kid, ctx []byte, err error) {
	if len(envelope) > MaxEnvelopeSize {
		return Kid{}, Kid{}, nil, ErrTooLarge
	}
	var e envelopeWire
	if err := cbor.Unmarshal(envelope, &e); err != nil {
		return Kid{}, Kid{}, nil, ErrMalformed
	}
	if err := CheckGeneration(e.G); err != nil {
		return Kid{}, Kid{}, nil, err
	}
	if len(e.Sender) != KidSize {
		return Kid{}, Kid{}, nil, ErrMalformed
	}
	if len(e.Recipient) != KidSize {
		return Kid{}, Kid{}, nil, ErrMalformed
	}
	if len(e.Ctx) > MaxSCContext {
		return Kid{}, Kid{}, nil, ErrMalformed
	}
	return Kid(e.Sender), Kid(e.Recipient), e.Ctx, nil
}
