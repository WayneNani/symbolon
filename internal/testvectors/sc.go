package testvectors

import (
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/crypto/forge"
)

type envelope struct {
	Sender    []byte `cbor:"sender"`
	Recipient []byte `cbor:"recipient"`
	Ctx       []byte `cbor:"ctx"`
	Enc       []byte `cbor:"enc"`
	Ct        []byte `cbor:"ct"`
}

type envelopeExtra struct {
	Sender    []byte `cbor:"sender"`
	Recipient []byte `cbor:"recipient"`
	Ctx       []byte `cbor:"ctx"`
	Enc       []byte `cbor:"enc"`
	Ct        []byte `cbor:"ct"`
	V         uint64 `cbor:"v"`
}

func kid(k *crypto.AuthorityKeys) []byte {
	id := k.Kid()
	return id[:]
}

func genSC() (*File, error) {
	f := &File{Construction: "sc", Spec: "review-draft0 A7, A8",
		Notes: "Envelope = CBOR{sender, recipient, ctx, enc, ct}; ctx is the canonical CBOR of the context map, carried " +
			"as a byte string. recipient_seed is the recipient's 160-byte authority seed (A9 layout); expected_sender " +
			"is the bundle the recipient expects as sender and expected_ctx the ctx it expects (SC-3). HPKE sealing " +
			"is randomised, so envelopes are only opened."}
	alice, bob, carol, mallory := authority("alice"), authority("bob"), authority("carol"), authority("mallory")
	ctx := mustCBOR(map[string]any{"op": "grant-tk", "vault": seq(0x30, 16), "epoch": uint64(2), "member": kid(bob)})
	tk := seq(0x60, 32)
	pos := []struct {
		name    string
		payload []byte
	}{
		{"grant tk", tk},
		{"empty payload", []byte{}},
	}
	var env []byte
	for _, p := range pos {
		e, err := crypto.SCSeal(alice, bob.Bundle(), ctx, p.payload)
		if err != nil {
			return nil, err
		}
		if env == nil {
			env = e
		}
		f.Vectors = append(f.Vectors, Vector{
			Name:   p.name,
			Input:  map[string]string{"recipient_seed": h(bob.Seed()), "expected_sender": h(alice.Bundle().Bytes()), "expected_ctx": h(ctx), "envelope": h(e)},
			Output: map[string]string{"payload": h(p.payload)},
			Valid:  true,
		})
	}
	var e envelope
	if err := cbor.Unmarshal(env, &e); err != nil {
		return nil, err
	}
	mod := func(m func(*envelope)) []byte {
		x := e
		m(&x)
		return mustCBOR(x)
	}
	honest := forge.Fields{Sender: alice.Kid(), Recipient: bob.Kid(), EncryptTo: bob.Bundle(), Ctx: ctx, Payload: tk,
		Signer: alice, SignedSender: alice.Kid(), SignedRecipient: bob.Kid()}
	forwarded := honest
	forwarded.Recipient, forwarded.EncryptTo = carol.Kid(), carol.Bundle()
	unsigned := honest
	unsigned.Signer = nil
	wrongSigner := honest
	wrongSigner.Signer = mallory
	ctx2 := mustCBOR(map[string]any{"op": "grant-tk", "vault": seq(0x30, 16), "epoch": uint64(3), "member": kid(bob)})
	neg := []struct {
		name      string
		recipient *crypto.AuthorityKeys
		sender    *crypto.AuthorityKeys
		ctx       []byte
		env       []byte
	}{
		{"wrong expected sender", bob, mallory, ctx, env},
		{"opened by another recipient", carol, alice, ctx, env},
		{"unexpected ctx", bob, alice, ctx2, env},
		{"recipient field rewritten", carol, alice, ctx, mod(func(x *envelope) { x.Recipient = kid(carol) })},
		{"sender field rewritten", bob, mallory, ctx, mod(func(x *envelope) { x.Sender = kid(mallory) })},
		{"modified ctx", bob, alice, ctx, mod(func(x *envelope) { x.Ctx = ctx2 })},
		{"modified ctx that the caller expects", bob, alice, ctx2, mod(func(x *envelope) { x.Ctx = ctx2 })},
		{"modified enc", bob, alice, ctx, mod(func(x *envelope) { x.Enc = flip(x.Enc, 7) })},
		{"modified ct", bob, alice, ctx, mod(func(x *envelope) { x.Ct = flip(x.Ct, 7) })},
		{"forwarded envelope (signature names bob, sent to carol)", carol, alice, ctx, forge.Envelope(forwarded)},
		{"missing signature", bob, alice, ctx, forge.Envelope(unsigned)},
		{"signed by another key", bob, alice, ctx, forge.Envelope(wrongSigner)},
		{"truncated envelope", bob, alice, ctx, env[:len(env)-1]},
		{"unknown envelope field", bob, alice, ctx, mustCBOR(envelopeExtra{Sender: e.Sender, Recipient: e.Recipient, Ctx: e.Ctx, Enc: e.Enc, Ct: e.Ct, V: 1})},
	}
	for _, n := range neg {
		_, err := crypto.SCOpen(n.recipient, n.sender.Bundle(), n.ctx, n.env)
		v, err := negative(n.name, map[string]string{
			"recipient_seed": h(n.recipient.Seed()), "expected_sender": h(n.sender.Bundle().Bytes()),
			"expected_ctx": h(n.ctx), "envelope": h(n.env),
		}, err)
		if err != nil {
			return nil, err
		}
		f.Vectors = append(f.Vectors, v)
	}
	return f, nil
}
