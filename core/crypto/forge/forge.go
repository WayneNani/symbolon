// Package forge builds deliberately malformed signcryption envelopes for the negative cases of the test vectors
// (spec/test-vectors/sc.json): surreptitiously forwarded envelopes, envelopes without signature and envelopes
// signed by the wrong key. It re-implements the A8 envelope layout independently of package crypto, so the
// generator also cross-checks crypto.SCSeal. HPKESeal and HPKEOpen do the same for the bare HPKE suite
// (spec/test-vectors/hpke.json).
//
// Production code MUST NOT import this package; only internal/testvectors and tests do.
package forge

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mlkem"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
)

// Fields chooses every part of an envelope independently.
type Fields struct {
	// Sender and Recipient are the kids in the envelope header and in the HPKE info.
	Sender, Recipient crypto.Kid
	// EncryptTo is the bundle whose X-Wing key the HPKE ciphertext is encrypted to.
	EncryptTo *crypto.Bundle
	// Ctx and Payload are the context (canonical CBOR) and the payload.
	Ctx, Payload []byte
	// Signer signs the inner message under label "sc"; nil leaves out the "sig" field.
	Signer *crypto.AuthorityKeys
	// SignedSender and SignedRecipient are the kids inside the signed message.
	SignedSender, SignedRecipient crypto.Kid
	// Generation is the envelope's field g (spec 01 §9); 0 means crypto.Generation.
	Generation byte
	// InfoGeneration is the byte g of the HPKE info; 0 means the envelope's generation.
	InfoGeneration byte
}

type signed struct {
	Ctx         []byte `cbor:"ctx"`
	Sender      []byte `cbor:"sender"`
	Recipient   []byte `cbor:"recipient"`
	PayloadHash []byte `cbor:"payload_hash"`
}

type info struct {
	Ctx       []byte `cbor:"ctx"`
	Sender    []byte `cbor:"sender"`
	Recipient []byte `cbor:"recipient"`
}

type sig struct {
	G  uint64 `cbor:"g"`
	Ed []byte `cbor:"ed"`
	ML []byte `cbor:"ml"`
}

type plainSigned struct {
	Payload []byte `cbor:"payload"`
	Sig     sig    `cbor:"sig"`
}

type plainUnsigned struct {
	Payload []byte `cbor:"payload"`
}

type envelope struct {
	G         uint64 `cbor:"g"`
	Sender    []byte `cbor:"sender"`
	Recipient []byte `cbor:"recipient"`
	Ctx       []byte `cbor:"ctx"`
	Enc       []byte `cbor:"enc"`
	Ct        []byte `cbor:"ct"`
}

// Envelope returns the CBOR envelope described by f.
func Envelope(f Fields) []byte {
	payload := append([]byte{}, f.Payload...)
	var pt []byte
	if f.Signer == nil {
		pt = must(cbor.Marshal(plainUnsigned{Payload: payload}))
	} else {
		ph := crypto.Hash(payload)
		msg := must(cbor.Marshal(signed{Ctx: f.Ctx, Sender: f.SignedSender[:], Recipient: f.SignedRecipient[:],
			PayloadHash: ph[:]}))
		s := must(f.Signer.Sign("sc", msg))
		var w sig
		must(0, cbor.Unmarshal(s.Bytes(), &w))
		pt = must(cbor.Marshal(plainSigned{Payload: payload, Sig: w}))
	}
	ih := crypto.Hash(must(cbor.Marshal(info{Ctx: f.Ctx, Sender: f.Sender[:], Recipient: f.Recipient[:]})))
	aad := crypto.Hash(f.Ctx)
	pk := must(hpke.MLKEM768X25519().NewPublicKey(f.EncryptTo.KEMPublicKey()))
	g := f.Generation
	if g == 0 {
		g = crypto.Generation
	}
	ig := f.InfoGeneration
	if ig == 0 {
		ig = g
	}
	info := append(append(crypto.Label("sc"), ig), ih[:]...)
	enc, s, err := hpke.NewSender(pk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info)
	sender := must(s, err)
	ct := must(sender.Seal(aad[:], pt))
	return must(cbor.Marshal(envelope{G: uint64(g), Sender: f.Sender[:], Recipient: f.Recipient[:], Ctx: f.Ctx,
		Enc: enc, Ct: ct}))
}

// HPKESeal seals pt to the X-Wing key of to with the HPKE suite of 01 §8 (base mode, single shot: X-Wing,
// HKDF-SHA256, ChaCha20-Poly1305), independently of package crypto.
func HPKESeal(to *crypto.Bundle, info, aad, pt []byte) (enc, ct []byte) {
	pk := must(hpke.MLKEM768X25519().NewPublicKey(to.KEMPublicKey()))
	enc, s, err := hpke.NewSender(pk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info)
	return enc, must(must(s, err).Seal(aad, pt))
}

// HPKEOpen opens a single-shot HPKE ciphertext of the suite of HPKESeal with the X-Wing key of a 160-byte A9 seed
// (01 §7: ML-KEM-768 from seed[64:128], X25519 from seed[128:160]), independently of package crypto.
func HPKEOpen(seed, enc, info, aad, ct []byte) ([]byte, error) {
	dk := must(mlkem.NewDecapsulationKey768(seed[64:128]))
	x := must(ecdh.X25519().NewPrivateKey(seed[128:160]))
	sk := must(hpke.NewHybridPrivateKey(dk, x))
	r, err := hpke.NewRecipient(enc, sk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info)
	if err != nil {
		return nil, err
	}
	return r.Open(aad, ct)
}

// must panics on errors that valid inputs (bundles parsed by package crypto) cannot produce.
func must[T any](v T, err error) T {
	if err != nil {
		panic("forge: " + err.Error())
	}
	return v
}
