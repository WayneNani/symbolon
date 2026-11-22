// Package forge builds deliberately malformed signcryption envelopes for the negative cases of the test vectors
// (spec/test-vectors/sc.json): surreptitiously forwarded envelopes, envelopes without signature and envelopes
// signed by the wrong key. It re-implements the A8 envelope layout independently of package crypto, so the
// generator also cross-checks crypto.SCSeal.
//
// Production code MUST NOT import this package; only internal/testvectors and tests do.
package forge

import (
	"crypto/hpke"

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
	enc, s, err := hpke.NewSender(pk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), append(crypto.Label("sc"), ih[:]...))
	sender := must(s, err)
	ct := must(sender.Seal(aad[:], pt))
	return must(cbor.Marshal(envelope{Sender: f.Sender[:], Recipient: f.Recipient[:], Ctx: f.Ctx, Enc: enc, Ct: ct}))
}

// must panics on errors that valid inputs (bundles parsed by package crypto) cannot produce.
func must[T any](v T, err error) T {
	if err != nil {
		panic("forge: " + err.Error())
	}
	return v
}
