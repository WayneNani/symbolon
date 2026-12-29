package testvectors

import (
	"bytes"

	"github.com/WayneNani/symbolon/core/crypto"
)

type bundle struct {
	G     uint64 `cbor:"g"`
	SigEd []byte `cbor:"sig_ed"`
	SigML []byte `cbor:"sig_ml"`
	KEM   []byte `cbor:"kem"`
}

type bundleExtra struct {
	G     uint64 `cbor:"g"`
	SigEd []byte `cbor:"sig_ed"`
	SigML []byte `cbor:"sig_ml"`
	KEM   []byte `cbor:"kem"`
	V     uint64 `cbor:"v"`
}

// bundleNoGen is a bundle without the generation field g.
type bundleNoGen struct {
	SigEd []byte `cbor:"sig_ed"`
	SigML []byte `cbor:"sig_ml"`
	KEM   []byte `cbor:"kem"`
}

func genKid() (*File, error) {
	f := &File{Construction: "kid", Spec: "01 §7 (A5, A6), BV-1..BV-5",
		Notes: "bundle = CBOR{g, sig_ed, sig_ml, kem} with the generation g = 1 (01 §1.1); kid = H(LABEL(\"kid\") || bundle). Negative vectors are bundles " +
			"that MUST be rejected when parsed."}
	for _, name := range []string{"alice", "bob", "carol"} {
		k := authority(name)
		f.Vectors = append(f.Vectors, Vector{
			Name:   name,
			Input:  map[string]string{"bundle": h(k.Bundle().Bytes())},
			Output: map[string]string{"kid": h(kid(k))},
			Valid:  true,
		})
	}
	b := authority("alice").Bundle()
	ed, ml, kem := b.Ed25519PublicKey(), b.MLDSAPublicKey(), b.KEMPublicKey()
	enc := func(ed, ml, kem []byte) []byte { return mustCBOR(bundle{G: 1, SigEd: ed, SigML: ml, KEM: kem}) }
	point := len(kem) - 97 // the uncompressed P-384 point (0x04 ‖ x ‖ y) ends kem
	offCurve := flip(kem, -1)
	hybrid := bytes.Clone(kem)
	hybrid[point] = 0x06 | kem[len(kem)-1]&1 // the X9.62 hybrid form: the same point, a second encoding
	compressed := append(bytes.Clone(kem[:point]), 0x02|kem[len(kem)-1]&1)
	compressed = append(compressed, kem[point+1:point+49]...)
	badKEM := bytes.Clone(kem)
	copy(badKEM, bytes.Repeat([]byte{0xff}, 8))
	nonCanonical := append([]byte{0xb9, 0x00, 0x04}, b.Bytes()[1:]...)
	neg := []struct {
		name string
		in   []byte
	}{
		{"ed25519 identity (small order)", enc(hexMust("0100000000000000000000000000000000000000000000000000000000000000"), ml, kem)},
		{"ed25519 point of order 2", enc(hexMust("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"), ml, kem)},
		{"ed25519 non-canonical encoding", enc(hexMust("f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"), ml, kem)},
		{"ed25519 not on curve", enc(hexMust("efffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"), ml, kem)},
		{"ed25519 key truncated", enc(ed[:31], ml, kem)},
		{"ml-dsa key truncated", enc(ed, ml[:len(ml)-1], kem)},
		{"ml-kem key not reduced", enc(ed, ml, badKEM)},
		{"p-384 point not on the curve", enc(ed, ml, offCurve)},
		{"p-384 point in hybrid form", enc(ed, ml, hybrid)},
		{"p-384 point compressed", enc(ed, ml, compressed)},
		{"kem key truncated", enc(ed, ml, kem[:len(kem)-1])},
		{"unknown field", mustCBOR(bundleExtra{G: 1, SigEd: ed, SigML: ml, KEM: kem, V: 1})},
		{"bundle of an unknown generation", mustCBOR(bundle{G: 2, SigEd: ed, SigML: ml, KEM: kem})},
		{"bundle without generation field", mustCBOR(bundleNoGen{SigEd: ed, SigML: ml, KEM: kem})},
		{"non-canonical cbor (map length)", nonCanonical},
	}
	for _, n := range neg {
		_, err := crypto.ParseBundle(n.in)
		v, err := negative(n.name, map[string]string{"bundle": h(n.in)}, err)
		if err != nil {
			return nil, err
		}
		f.Vectors = append(f.Vectors, v)
	}
	return f, nil
}

func genAuthoritySeed() (*File, error) {
	f := &File{Construction: "authority-seed", Spec: "01 §7 key seeds (A9)",
		Notes: "okm = HKDF(ikm = secret, salt = authority_id, info = LABEL(\"authority-seed\"), L = 176); Ed25519 seed " +
			"okm[0:32], ML-DSA-87 seed okm[32:64], ML-KEM-1024 seed (d || z) okm[64:128], P-384 private key " +
			"okm[128:176]; kem = ML-KEM-1024 encapsulation key || uncompressed P-384 public key."}
	cases := []struct {
		name          string
		secret, authz []byte
	}{
		{"prf output", seq(0x00, 32), seq(0x80, 16)},
		{"recovery code bits", append([]byte{0x02}, seq(0x11, 16)...), seq(0x90, 16)},
		{"minimum secret length (16 bytes)", seq(0x20, 16), seq(0xb0, 16)},
	}
	for _, c := range cases {
		k, err := crypto.DeriveAuthorityKeys(c.secret, c.authz)
		if err != nil {
			return nil, err
		}
		b := k.Bundle()
		f.Vectors = append(f.Vectors, Vector{
			Name:  c.name,
			Input: map[string]string{"secret": h(c.secret), "authority_id": h(c.authz)},
			Output: map[string]string{
				"okm": h(k.Seed()), "sig_ed": h(b.Ed25519PublicKey()), "sig_ml": h(b.MLDSAPublicKey()),
				"kem": h(b.KEMPublicKey()), "bundle": h(b.Bytes()), "kid": h(kid(k)),
			},
			Valid: true,
		})
	}
	return f, nil
}
