package testvectors

import (
	"bytes"
	"crypto/elliptic"
	"fmt"
	"math/big"

	"github.com/WayneNani/symbolon/core/crypto/forge"
)

func genHPKE() (*File, error) {
	f := &File{Construction: "hpke", Spec: "01 §8 (A7); RFC 9180 base mode",
		Notes: "Suite: KEM MLKEM1024-P384 (0x0051), KDF HKDF-SHA256, AEAD ChaCha20-Poly1305, base mode, " +
			"single shot: enc, ctx = SetupBaseS(pk, info); ct = ctx.Seal(aad, pt). recipient_seed is the recipient's " +
			"176-byte authority seed (A9 layout, authority-seed.json); its KEM key is ML-KEM-1024 from seed[64:128] " +
			"and P-384 from seed[128:176]. The vectors were sealed under fixed test randomness by an implementation " +
			"independent of core/crypto (core/crypto/forge); HPKE sealing is randomised, so implementations check " +
			"them by opening. Every failure is error auth (one error class, as CA-5)."}
	recipient, other := authority("hpke-recipient"), authority("hpke-other")
	seed, otherSeed := []byte(recipient.Seed()), []byte(other.Seed())
	pos := []struct {
		name          string
		info, aad, pt []byte
	}{
		{"basic", []byte("symbolon/v1/sc test info"), []byte("aad"), seq(0x00, 64)},
		{"empty aad and plaintext", []byte("symbolon/v1/sc test info"), nil, nil},
		{"32-byte key as plaintext", seq(0x40, 96), seq(0x80, 32), seq(0x10, 32)},
	}
	var enc, ct []byte
	for i, p := range pos {
		e, c := forge.HPKESeal(recipient.Bundle(), p.info, p.aad, p.pt)
		if i == 0 {
			enc, ct = e, c
		}
		f.Vectors = append(f.Vectors, Vector{Name: p.name, Input: map[string]string{
			"recipient_seed": h(seed), "info": h(p.info), "aad": h(p.aad), "enc": h(e), "ct": h(c)},
			Output: map[string]string{"pt": h(p.pt)}, Valid: true})
	}
	info, aad := pos[0].info, pos[0].aad
	neg := []struct {
		name               string
		seed               []byte
		enc, info, aad, ct []byte
	}{
		{"wrong info", seed, enc, append(append([]byte{}, info...), 'x'), aad, ct},
		{"wrong aad", seed, enc, info, []byte("aae"), ct},
		{"modified enc (ML-KEM part)", seed, flip(enc, 0), info, aad, ct},
		{"modified enc (P-384 part)", seed, flip(enc, -1), info, aad, ct},
		// −P has the same x and so the same ECDH secret: only the KEM's combiner, which hashes the point, rejects it.
		{"modified enc (P-384 point negated)", seed, negatePoint(enc), info, aad, ct},
		{"truncated enc", seed, enc[:len(enc)-1], info, aad, ct},
		{"modified ct", seed, enc, info, aad, flip(ct, 0)},
		{"modified tag", seed, enc, info, aad, flip(ct, -1)},
		{"truncated ct", seed, enc, info, aad, ct[:len(ct)-1]},
		{"other recipient", otherSeed, enc, info, aad, ct},
	}
	for _, n := range neg {
		if _, err := forge.HPKEOpen(n.seed, n.enc, n.info, n.aad, n.ct); err == nil {
			return nil, fmt.Errorf("negative case %q was accepted", n.name)
		}
		f.Vectors = append(f.Vectors, Vector{Name: n.name, Input: map[string]string{
			"recipient_seed": h(n.seed), "info": h(n.info), "aad": h(n.aad), "enc": h(n.enc), "ct": h(n.ct)},
			Valid: false, Error: "auth"})
	}
	return f, nil
}

// negatePoint returns enc with the P-384 point 0x04 ‖ x ‖ y at its end replaced by its negative (x, p − y).
func negatePoint(enc []byte) []byte {
	out := bytes.Clone(enc)
	y := out[len(out)-48:]
	new(big.Int).Sub(elliptic.P384().Params().P, new(big.Int).SetBytes(y)).FillBytes(y)
	return out
}
