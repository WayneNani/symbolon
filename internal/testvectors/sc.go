package testvectors

import (
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/crypto/forge"
)

type envelope struct {
	G         uint64 `cbor:"g"`
	Sender    []byte `cbor:"sender"`
	Recipient []byte `cbor:"recipient"`
	Ctx       []byte `cbor:"ctx"`
	Enc       []byte `cbor:"enc"`
	Ct        []byte `cbor:"ct"`
}

type envelopeExtra struct {
	G         uint64 `cbor:"g"`
	Sender    []byte `cbor:"sender"`
	Recipient []byte `cbor:"recipient"`
	Ctx       []byte `cbor:"ctx"`
	Enc       []byte `cbor:"enc"`
	Ct        []byte `cbor:"ct"`
	V         uint64 `cbor:"v"`
}

// akCtx is the ctx of op "ak" (02 §10): {op, account, entry, ?pairing}.
func akCtx(entry, pairing []byte) []byte {
	m := map[string]any{"op": "ak", "account": accountID, "entry": entry}
	if pairing != nil {
		m["pairing"] = pairing
	}
	return mustCBOR(m)
}

func kid(k *crypto.AuthorityKeys) []byte {
	id := k.Kid()
	return id[:]
}

func genSC() (*File, error) {
	f := &File{Construction: "sc", Spec: "01 §8, §9 (A7, A8); ctx maps and payloads 02 §10",
		Notes: "Envelope = CBOR{g, sender, recipient, ctx, enc, ct}; g is the generation of the recipient's bundle " +
			"(01 §1.1, 1) and enters the HPKE info LABEL(\"sc\") || g || H(CBOR{ctx, sender, recipient}) as one byte; " +
			"the signature inside is {g, ed, ml} (sign.json). ctx is the canonical CBOR of the context map, carried " +
			"as a byte string. recipient_seed is the recipient's 160-byte authority seed (A9 layout); expected_sender " +
			"is the bundle the recipient expects as sender and expected_ctx the ctx it expects (SC-3). HPKE sealing " +
			"is randomised, so envelopes are only opened."}
	devE, devN, devX, mallory := authority("device-e"), authority("device-n"), authority("device-x"), authority("mallory")
	adminID, memberID := authority("identity-admin"), authority("identity-member")
	ak := seq(0x60, 32)
	entry := seq(0x70, 32) // entry_hash of the add-authority entry that names device-n
	ctx := akCtx(entry, nil)
	tks := [][]byte{seq(0x00, 32), seq(0x20, 32), seq(0x40, 32)}
	pos := []struct {
		name              string
		sender, recipient *crypto.AuthorityKeys
		ctx, payload      []byte
	}{
		{"ak to a new device authority (add-authority)", devE, devN, ctx, mustCBOR(map[string]any{"ak": ak})},
		{"ak during pairing", devE, devN, akCtx(entry, seq(0x90, 16)), mustCBOR(map[string]any{"ak": ak})},
		{"tk epochs 0..2 to a member identity (grant)", adminID, memberID,
			mustCBOR(map[string]any{"op": "tk", "vault": vaultID, "epoch": uint64(2), "principal": accountID}),
			mustCBOR(map[string]any{"first": uint64(0), "tks": tks})},
	}
	var env []byte
	for _, p := range pos {
		e, err := crypto.SCSeal(p.sender, p.recipient.Bundle(), p.ctx, p.payload)
		if err != nil {
			return nil, err
		}
		if env == nil {
			env = e
		}
		f.Vectors = append(f.Vectors, Vector{
			Name: p.name,
			Input: map[string]string{"recipient_seed": h(p.recipient.Seed()), "expected_sender": h(p.sender.Bundle().Bytes()),
				"expected_ctx": h(p.ctx), "envelope": h(e)},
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
	akPayload := mustCBOR(map[string]any{"ak": ak})
	honest := forge.Fields{Sender: devE.Kid(), Recipient: devN.Kid(), EncryptTo: devN.Bundle(), Ctx: ctx, Payload: akPayload,
		Signer: devE, SignedSender: devE.Kid(), SignedRecipient: devN.Kid()}
	forwarded := honest
	forwarded.Recipient, forwarded.EncryptTo = devX.Kid(), devX.Bundle()
	unsigned := honest
	unsigned.Signer = nil
	wrongSigner := honest
	wrongSigner.Signer = mallory
	otherInfoGen := honest
	otherInfoGen.InfoGeneration = 2
	ctx2 := akCtx(seq(0x71, 32), nil) // names another entry
	neg := []struct {
		name      string
		recipient *crypto.AuthorityKeys
		sender    *crypto.AuthorityKeys
		ctx       []byte
		env       []byte
	}{
		{"wrong expected sender", devN, mallory, ctx, env},
		{"opened by another authority", devX, devE, ctx, env},
		{"ctx names another entry", devN, devE, ctx2, env},
		{"recipient field rewritten", devX, devE, ctx, mod(func(x *envelope) { x.Recipient = kid(devX) })},
		{"sender field rewritten", devN, mallory, ctx, mod(func(x *envelope) { x.Sender = kid(mallory) })},
		{"modified ctx", devN, devE, ctx, mod(func(x *envelope) { x.Ctx = ctx2 })},
		{"modified ctx that the caller expects", devN, devE, ctx2, mod(func(x *envelope) { x.Ctx = ctx2 })},
		{"modified enc", devN, devE, ctx, mod(func(x *envelope) { x.Enc = flip(x.Enc, 7) })},
		{"modified ct", devN, devE, ctx, mod(func(x *envelope) { x.Ct = flip(x.Ct, 7) })},
		{"forwarded envelope (signature names device-n, sent to device-x)", devX, devE, ctx, forge.Envelope(forwarded)},
		{"missing signature", devN, devE, ctx, forge.Envelope(unsigned)},
		{"signed by another key", devN, devE, ctx, forge.Envelope(wrongSigner)},
		{"truncated envelope", devN, devE, ctx, env[:len(env)-1]},
		{"envelope of an unknown generation", devN, devE, ctx, mod(func(x *envelope) { x.G = 2 })},
		{"hpke info of another generation", devN, devE, ctx, forge.Envelope(otherInfoGen)},
		{"unknown envelope field", devN, devE, ctx, mustCBOR(envelopeExtra{G: e.G, Sender: e.Sender, Recipient: e.Recipient, Ctx: e.Ctx, Enc: e.Enc, Ct: e.Ct, V: 1})},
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
