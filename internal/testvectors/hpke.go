package testvectors

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mlkem"
	"fmt"
)

// xwingKey derives the X-Wing private key of an authority from its 160-byte A9 seed the way 01 §7 lays it out:
// ML-KEM-768 from seed[64:128] (d ‖ z), X25519 from seed[128:160] (OI-15).
func xwingKey(seed []byte) (hpke.PrivateKey, error) {
	dk, err := mlkem.NewDecapsulationKey768(seed[64:128])
	if err != nil {
		return nil, err
	}
	x, err := ecdh.X25519().NewPrivateKey(seed[128:160])
	if err != nil {
		return nil, err
	}
	return hpke.NewHybridPrivateKey(dk, x)
}

func hpkeOpenVec(sk hpke.PrivateKey, enc, info, aad, ct []byte) ([]byte, error) {
	r, err := hpke.NewRecipient(enc, sk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info)
	if err != nil {
		return nil, err
	}
	return r.Open(aad, ct)
}

func genHPKE() (*File, error) {
	f := &File{Construction: "hpke", Spec: "01 §8 (A7); RFC 9180 base mode",
		Notes: "Suite: KEM X-Wing (MLKEM768-X25519, 0x647a), KDF HKDF-SHA256, AEAD ChaCha20-Poly1305, base mode, " +
			"single shot: enc, ctx = SetupBaseS(pk, info); ct = ctx.Seal(aad, pt). recipient_seed is the recipient's " +
			"160-byte authority seed (A9 layout, authority-seed.json); its X-Wing key is ML-KEM-768 from seed[64:128] " +
			"and X25519 from seed[128:160]. The vectors were sealed under fixed test randomness; HPKE sealing is " +
			"randomised, so implementations check them by opening. Every failure is error auth (one error class, " +
			"as CA-5)."}
	recipient := authority("hpke-recipient")
	seed := []byte(recipient.Seed())
	sk, err := xwingKey(seed)
	if err != nil {
		return nil, err
	}
	other, err := xwingKey(authority("hpke-other").Seed())
	if err != nil {
		return nil, err
	}
	pos := []struct {
		name          string
		info, aad, pt []byte
	}{
		{"basic", []byte("symbolon/v1/sc test info"), []byte("aad"), seq(0x00, 64)},
		{"empty aad and plaintext", []byte("symbolon/v1/sc test info"), nil, nil},
		{"32-byte key as plaintext", seq(0x40, 96), seq(0x80, 32), seq(0x10, 32)},
	}
	type sealed struct{ info, aad, pt, enc, ct []byte }
	var basic sealed
	for i, p := range pos {
		enc, s, err := hpke.NewSender(sk.PublicKey(), hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), p.info)
		if err != nil {
			return nil, err
		}
		ct, err := s.Seal(p.aad, p.pt)
		if err != nil {
			return nil, err
		}
		if i == 0 {
			basic = sealed{p.info, p.aad, p.pt, enc, ct}
		}
		f.Vectors = append(f.Vectors, Vector{Name: p.name, Input: map[string]string{
			"recipient_seed": h(seed), "info": h(p.info), "aad": h(p.aad), "enc": h(enc), "ct": h(ct)},
			Output: map[string]string{"pt": h(p.pt)}, Valid: true})
	}
	b := basic
	neg := []struct {
		name               string
		sk                 hpke.PrivateKey
		enc, info, aad, ct []byte
	}{
		{"wrong info", sk, b.enc, append(append([]byte{}, b.info...), 'x'), b.aad, b.ct},
		{"wrong aad", sk, b.enc, b.info, []byte("aae"), b.ct},
		{"modified enc (ML-KEM part)", sk, flip(b.enc, 0), b.info, b.aad, b.ct},
		{"modified enc (X25519 part)", sk, flip(b.enc, -1), b.info, b.aad, b.ct},
		{"truncated enc", sk, b.enc[:len(b.enc)-1], b.info, b.aad, b.ct},
		{"modified ct", sk, b.enc, b.info, b.aad, flip(b.ct, 0)},
		{"modified tag", sk, b.enc, b.info, b.aad, flip(b.ct, -1)},
		{"truncated ct", sk, b.enc, b.info, b.aad, b.ct[:len(b.ct)-1]},
		{"other recipient", other, b.enc, b.info, b.aad, b.ct},
	}
	otherSeed := []byte(authority("hpke-other").Seed())
	for _, n := range neg {
		if _, err := hpkeOpenVec(n.sk, n.enc, n.info, n.aad, n.ct); err == nil {
			return nil, fmt.Errorf("negative case %q was accepted", n.name)
		}
		s := seed
		if n.sk == other {
			s = otherSeed
		}
		f.Vectors = append(f.Vectors, Vector{Name: n.name, Input: map[string]string{
			"recipient_seed": h(s), "info": h(n.info), "aad": h(n.aad), "enc": h(n.enc), "ct": h(n.ct)},
			Valid: false, Error: "auth"})
	}
	return f, nil
}
