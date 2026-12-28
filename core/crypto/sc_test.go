package crypto

import (
	"bytes"
	"crypto/mlkem"
	"testing"
)

// akCtx is the ctx map of op "ak" (spec 02 §10).
type akCtx struct {
	Op      string `cbor:"op"`
	Account []byte `cbor:"account"`
	Entry   []byte `cbor:"entry"`
}

// craft builds an envelope like SCSeal but lets a test choose every field independently.
type craft struct {
	sender, recipient Kid     // envelope header and HPKE info
	to                *Bundle // HPKE recipient key
	ctx, payload      []byte
	signer            *AuthorityKeys // nil: no signature
	signedRecipient   Kid            // recipient inside the signed message
	plaintext         []byte         // if set, replaces the HPKE plaintext
	gen, infoGen      byte           // envelope field g and the g of the HPKE info; 0 means Generation
}

func (c craft) envelope(t *testing.T) []byte {
	t.Helper()
	sw := sigWire{G: Generation} // without a signer: an empty signature of generation 1
	if c.signer != nil {
		ph := Hash(c.payload)
		signed := mustCBOR(t, scSigned{Ctx: c.ctx, Sender: c.sender[:], Recipient: c.signedRecipient[:], PayloadHash: ph[:]})
		sig, err := c.signer.Sign("sc", signed)
		if err != nil {
			t.Fatal(err)
		}
		sw = sig.wire()
	}
	pt := c.plaintext
	if pt == nil {
		pt = mustCBOR(t, scPlain{Payload: c.payload, Sig: sw})
	}
	g, ig := orGeneration(c.gen), orGeneration(c.infoGen)
	enc, ct := hpkeSeal(gen1, c.to.kem, scHPKEInfo(otherSuite(ig), c.ctx, c.sender[:], c.recipient[:]), scHPKEAAD(c.ctx), pt)
	return mustCBOR(t, envelopeWire{G: uint64(g), Sender: c.sender[:], Recipient: c.recipient[:], Ctx: c.ctx,
		Enc: enc, Ct: ct})
}

// orGeneration returns g, or Generation for 0.
func orGeneration(g byte) byte {
	if g == 0 {
		return Generation
	}
	return g
}

type envExtra struct {
	G         uint64 `cbor:"g"`
	Sender    []byte `cbor:"sender"`
	Recipient []byte `cbor:"recipient"`
	Ctx       []byte `cbor:"ctx"`
	Enc       []byte `cbor:"enc"`
	Ct        []byte `cbor:"ct"`
	X         []byte `cbor:"x"`
}

func TestSCRoundTrip(t *testing.T) {
	a, b, _, _ := fixtures(t)
	ctx := mustCBOR(t, akCtx{Op: "ak", Account: bytes.Repeat([]byte{1}, 16), Entry: bytes.Repeat([]byte{2}, 32)})
	for _, payload := range [][]byte{mustCBOR(t, map[string][]byte{"ak": bytes.Repeat([]byte{4}, 32)}), nil, make([]byte, MaxSCPayload)} {
		env, err := SCSeal(a, b.Bundle(), ctx, payload)
		if err != nil {
			t.Fatal(err)
		}
		got, err := SCOpen(b, a.Bundle(), ctx, env)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatal("payload mismatch")
		}
	}
	// The crafting helper reproduces SCSeal exactly (cross-check of the test helper).
	env := craft{sender: a.Kid(), recipient: b.Kid(), to: b.Bundle(), ctx: ctx, payload: []byte("p"),
		signer: a, signedRecipient: b.Kid()}.envelope(t)
	if _, err := SCOpen(b, a.Bundle(), ctx, env); err != nil {
		t.Fatal(err)
	}
}

func TestSCSealRejects(t *testing.T) {
	a, b, _, _ := fixtures(t)
	tests := []struct {
		name    string
		ctx     []byte
		payload []byte
		err     error
	}{
		{"empty ctx", nil, []byte("p"), ErrMalformed},
		{"ctx too large", make([]byte, MaxSCContext+1), []byte("p"), ErrTooLarge},
		{"payload too large", []byte{0xa0}, make([]byte, MaxSCPayload+1), ErrTooLarge},
		{"max ctx", make([]byte, MaxSCContext), []byte("p"), nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := SCSeal(a, b.Bundle(), tc.ctx, tc.payload)
			wantErr(t, err, tc.err)
		})
	}
}

func TestSCOpenRejects(t *testing.T) {
	a, b, c, m := fixtures(t)
	ctx := mustCBOR(t, akCtx{Op: "ak", Account: bytes.Repeat([]byte{1}, 16), Entry: bytes.Repeat([]byte{2}, 32)})
	payload := mustCBOR(t, map[string][]byte{"ak": bytes.Repeat([]byte{4}, 32)})
	env, err := SCSeal(a, b.Bundle(), ctx, payload)
	if err != nil {
		t.Fatal(err)
	}
	var e envelopeWire
	if err := unmarshalForTest(env, &e); err != nil {
		t.Fatal(err)
	}
	reenc := func(mod func(*envelopeWire)) []byte {
		x := e
		mod(&x)
		return mustCBOR(t, x)
	}
	base := craft{sender: a.Kid(), recipient: b.Kid(), to: b.Bundle(), ctx: ctx, payload: payload,
		signer: a, signedRecipient: b.Kid()}
	// B decrypts A's envelope and forwards it to C, keeping A's signature (surreptitious forwarding).
	forwarded := base
	forwarded.recipient, forwarded.to = c.Kid(), c.Bundle()
	noSig := base
	noSig.signer = nil
	otherSigner := base
	otherSigner.signer = m
	garbagePT := base
	garbagePT.plaintext = []byte{0xff}
	otherInfoGen := base
	otherInfoGen.infoGen = 2
	// b with a bundle of another generation (only reachable in tests while one generation exists).
	b2 := *b
	bb := *b.bundle
	bb.s = otherSuite(2)
	b2.bundle = &bb
	b0 := *b
	bb0 := *b.bundle
	bb0.s = otherSuite(0)
	b0.bundle = &bb0
	big := make([]byte, MaxSCPayload+1)
	bigPH := Hash(big)
	bigSig, err := a.Sign("sc", mustCBOR(t, scSigned{Ctx: ctx, Sender: kidSlice(a), Recipient: kidSlice(b), PayloadHash: bigPH[:]}))
	if err != nil {
		t.Fatal(err)
	}
	bigPT := base
	bigPT.plaintext = mustCBOR(t, scPlain{Payload: big, Sig: bigSig.wire()})
	ctx2 := mustCBOR(t, akCtx{Op: "ak", Account: bytes.Repeat([]byte{1}, 16), Entry: bytes.Repeat([]byte{3}, 32)})
	tests := []struct {
		name      string
		recipient *AuthorityKeys
		sender    *Bundle
		ctx       []byte
		env       []byte
		err       error
	}{
		{"valid", b, a.Bundle(), ctx, env, nil},
		{"wrong recipient", c, a.Bundle(), ctx, env, ErrWrongRecipient},
		{"wrong expected sender", b, m.Bundle(), ctx, env, ErrWrongSender},
		{"unexpected ctx", b, a.Bundle(), ctx2, env, ErrWrongContext},
		{"recipient field swapped", c, a.Bundle(), ctx, reenc(func(x *envelopeWire) { x.Recipient = kidSlice(c) }), ErrAuth},
		{"sender field swapped", b, m.Bundle(), ctx, reenc(func(x *envelopeWire) { x.Sender = kidSlice(m) }), ErrAuth},
		{"modified ctx", b, a.Bundle(), ctx, reenc(func(x *envelopeWire) { x.Ctx = ctx2 }), ErrWrongContext},
		{"modified ctx, caller expects it", b, a.Bundle(), ctx2, reenc(func(x *envelopeWire) { x.Ctx = ctx2 }), ErrAuth},
		{"ctx too large", b, a.Bundle(), ctx, reenc(func(x *envelopeWire) { x.Ctx = make([]byte, MaxSCContext+1) }), ErrMalformed},
		{"modified enc", b, a.Bundle(), ctx, reenc(func(x *envelopeWire) { x.Enc = flip(x.Enc, 5) }), ErrAuth},
		{"enc point zero", b, a.Bundle(), ctx, reenc(func(x *envelopeWire) {
			x.Enc = append(bytes.Clone(x.Enc[:mlkem.CiphertextSize1024]), make([]byte, 97)...)
		}), ErrAuth},
		{"truncated enc", b, a.Bundle(), ctx, reenc(func(x *envelopeWire) { x.Enc = x.Enc[:EncSize-1] }), ErrAuth},
		{"modified ct", b, a.Bundle(), ctx, reenc(func(x *envelopeWire) { x.Ct = flip(x.Ct, 3) }), ErrAuth},
		{"truncated ct", b, a.Bundle(), ctx, reenc(func(x *envelopeWire) { x.Ct = x.Ct[:len(x.Ct)-1] }), ErrAuth},
		{"forwarded envelope", c, a.Bundle(), ctx, forwarded.envelope(t), ErrSignature},
		{"empty signature", b, a.Bundle(), ctx, noSig.envelope(t), ErrSignature},
		{"signature by other key", b, a.Bundle(), ctx, otherSigner.envelope(t), ErrSignature},
		{"malformed plaintext", b, a.Bundle(), ctx, garbagePT.envelope(t), ErrMalformed},
		{"payload too large", b, a.Bundle(), ctx, bigPT.envelope(t), ErrMalformed},
		{"truncated envelope", b, a.Bundle(), ctx, env[:len(env)-1], ErrMalformed},
		{"empty envelope", b, a.Bundle(), ctx, nil, ErrMalformed},
		{"generation 0", b, a.Bundle(), ctx, reenc(func(x *envelopeWire) { x.G = 0 }), ErrGeneration},
		{"generation 2", b, a.Bundle(), ctx, reenc(func(x *envelopeWire) { x.G = 2 }), ErrGeneration},
		{"recipient bundle of another generation", &b2, a.Bundle(), ctx, env, ErrWrongRecipient},
		{"recipient bundle of a lower generation", &b0, a.Bundle(), ctx, env, ErrWrongRecipient},
		{"hpke info of another generation", b, a.Bundle(), ctx, otherInfoGen.envelope(t), ErrAuth},
		{"unknown field", b, a.Bundle(), ctx, mustCBOR(t, envExtra{G: e.G, Sender: e.Sender, Recipient: e.Recipient, Ctx: e.Ctx,
			Enc: e.Enc, Ct: e.Ct, X: []byte{1}}), ErrMalformed},
		{"too large", b, a.Bundle(), ctx, make([]byte, MaxEnvelopeSize+1), ErrTooLarge},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := SCOpen(tc.recipient, tc.sender, tc.ctx, tc.env)
			wantErr(t, err, tc.err)
			if err != nil {
				if got != nil {
					t.Fatal("payload returned on error")
				}
				return
			}
			if !bytes.Equal(got, payload) {
				t.Fatal("payload mismatch")
			}
		})
	}
}

func kidSlice(k *AuthorityKeys) []byte {
	kid := k.Kid()
	return kid[:]
}

func TestEnvelopeHeader(t *testing.T) { // 23 AG-17
	a, b, _, _ := fixtures(t)
	ctx := mustCBOR(t, akCtx{Op: "ak", Account: bytes.Repeat([]byte{1}, 16), Entry: bytes.Repeat([]byte{2}, 32)})
	env, err := SCSeal(a, b.Bundle(), ctx, []byte("p"))
	if err != nil {
		t.Fatal(err)
	}
	s, r, c, err := EnvelopeHeader(env)
	if err != nil || s != a.Kid() || r != b.Kid() || !bytes.Equal(c, ctx) {
		t.Fatalf("header: %v", err)
	}
	k := a.Kid()
	if _, _, _, err := EnvelopeHeader(make([]byte, MaxEnvelopeSize+1)); err != ErrTooLarge {
		t.Errorf("too large: %v", err)
	}
	for name, e := range map[string][]byte{
		"not cbor":        {0xff},
		"short sender":    mustCBOR(t, envelopeWire{G: 1, Sender: k[:31], Recipient: k[:], Ctx: ctx}),
		"short recipient": mustCBOR(t, envelopeWire{G: 1, Sender: k[:], Recipient: k[:31], Ctx: ctx}),
		"long ctx": mustCBOR(t, envelopeWire{G: 1, Sender: k[:], Recipient: k[:],
			Ctx: make([]byte, MaxSCContext+1)}),
	} {
		if _, _, _, err := EnvelopeHeader(e); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, _, _, err := EnvelopeHeader(mustCBOR(t, envelopeWire{G: 2, Sender: k[:], Recipient: k[:], Ctx: ctx})); err != ErrGeneration {
		t.Errorf("generation 2: %v", err)
	}
	if _, _, c, err := EnvelopeHeader(mustCBOR(t, envelopeWire{G: 1, Sender: k[:], Recipient: k[:], Ctx: make([]byte, MaxSCContext)})); err != nil || len(c) != MaxSCContext {
		t.Errorf("largest ctx: %v", err)
	}
}
