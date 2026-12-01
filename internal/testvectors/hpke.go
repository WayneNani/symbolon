package testvectors

import (
	"fmt"

	"github.com/WayneNani/symbolon/core/crypto/forge"
)

func genHPKE() (*File, error) {
	f := &File{Construction: "hpke", Spec: "01 §8 (A7); RFC 9180 base mode",
		Notes: "Suite: KEM X-Wing (MLKEM768-X25519, 0x647a), KDF HKDF-SHA256, AEAD ChaCha20-Poly1305, base mode, " +
			"single shot: enc, ctx = SetupBaseS(pk, info); ct = ctx.Seal(aad, pt). recipient_seed is the recipient's " +
			"160-byte authority seed (A9 layout, authority-seed.json); its X-Wing key is ML-KEM-768 from seed[64:128] " +
			"and X25519 from seed[128:160]. The vectors were sealed under fixed test randomness by an implementation " +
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
		{"modified enc (X25519 part)", seed, flip(enc, -1), info, aad, ct},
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
