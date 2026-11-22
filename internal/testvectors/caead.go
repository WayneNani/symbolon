package testvectors

import (
	"bytes"

	"github.com/WayneNani/symbolon/core/crypto"
)

func itemAD(rev uint64) []byte {
	return mustCBOR(map[string]any{"vault": "v-0001", "item": "i-0001", "rev": rev})
}

func genCAEAD() (*File, error) {
	f := &File{Construction: "caead", Spec: "review-draft0 A2",
		Notes: "sealed = nonce(24) || commitment(32) || ct; ct includes the 16-byte Poly1305 tag; ad is canonical CBOR"}
	key := seq(0x00, crypto.KeySize)
	pos := []struct {
		name, label string
		ad, pt      []byte
	}{
		{"basic", "item", itemAD(3), []byte("correct horse battery staple")},
		{"empty plaintext", "item", itemAD(3), []byte{}},
		{"empty ad map", "item", []byte{0xa0}, []byte("x")},
		{"attachment chunk label", "attachment-chunk", itemAD(1), bytes.Repeat([]byte{0x5a}, 300)},
	}
	var basic []byte
	for _, p := range pos {
		sealed, err := crypto.CAEADSeal(key, p.label, p.ad, p.pt)
		if err != nil {
			return nil, err
		}
		if basic == nil {
			basic = sealed
		}
		f.Vectors = append(f.Vectors, Vector{
			Name:  p.name,
			Input: map[string]string{"key": h(key), "label": p.label, "ad": h(p.ad), "nonce": h(sealed[:crypto.NonceSize]), "pt": h(p.pt)},
			Output: map[string]string{
				"commitment": h(sealed[crypto.NonceSize : crypto.NonceSize+crypto.CommitmentSize]),
				"ct":         h(sealed[crypto.NonceSize+crypto.CommitmentSize:]),
				"sealed":     h(sealed),
			},
			Valid: true,
		})
	}
	neg := []struct {
		name, label string
		key, ad     []byte
		sealed      []byte
	}{
		{"wrong key", "item", seq(0x01, crypto.KeySize), itemAD(3), basic},
		{"wrong label", "vault-head", key, itemAD(3), basic},
		{"modified ad", "item", key, itemAD(4), basic},
		{"modified nonce", "item", key, itemAD(3), flip(basic, 0)},
		{"modified commitment", "item", key, itemAD(3), flip(basic, crypto.NonceSize)},
		{"modified ciphertext", "item", key, itemAD(3), flip(basic, crypto.NonceSize+crypto.CommitmentSize)},
		{"modified tag", "item", key, itemAD(3), flip(basic, -1)},
		{"truncated by one byte", "item", key, itemAD(3), basic[:len(basic)-1]},
		{"appended byte", "item", key, itemAD(3), append(bytes.Clone(basic), 0)},
		{"shorter than overhead", "item", key, itemAD(3), basic[:crypto.Overhead-1]},
	}
	for _, n := range neg {
		_, err := crypto.CAEADOpen(n.key, n.label, n.ad, n.sealed)
		v, err := negative(n.name, map[string]string{"key": h(n.key), "label": n.label, "ad": h(n.ad), "sealed": h(n.sealed)}, err)
		if err != nil {
			return nil, err
		}
		f.Vectors = append(f.Vectors, v)
	}
	return f, nil
}

func wrapAD(epoch uint64, akKid []byte) []byte {
	return mustCBOR(map[string]any{
		"account": seq(0xa0, 16), "ak_kid": akKid, "ak_epoch": epoch,
		"wrapper_kind": "passkey", "wrapper_id": seq(0xc0, 16),
	})
}

func genWrap() (*File, error) {
	f := &File{Construction: "wrap", Spec: "review-draft0 A3",
		Notes: "Wrap(kek, label, ad, key) = CAEAD.Seal(kek, \"wrap/\" || label, ad, key)"}
	kek := seq(0x40, crypto.KeySize)
	akKid := seq(0xb0, 16)
	pos := []struct {
		name, label string
		ad, key     []byte
	}{
		{"ak under passkey kek", "ak", wrapAD(1, akKid), seq(0x80, 32)},
		{"tk", "tk", mustCBOR(map[string]any{"vault": seq(0xd0, 16), "epoch": uint64(7)}), seq(0x90, 32)},
		{"authority seed", "authority-seed", mustCBOR(map[string]any{"authority": seq(0xe0, 16)}), seq(0x10, crypto.AuthoritySeedSize)},
	}
	var first []byte
	for _, p := range pos {
		w, err := crypto.Wrap(kek, p.label, p.ad, p.key)
		if err != nil {
			return nil, err
		}
		if first == nil {
			first = w
		}
		f.Vectors = append(f.Vectors, Vector{
			Name:   p.name,
			Input:  map[string]string{"kek": h(kek), "label": p.label, "ad": h(p.ad), "nonce": h(w[:crypto.NonceSize]), "key": h(p.key)},
			Output: map[string]string{"wrapped": h(w)},
			Valid:  true,
		})
	}
	asCAEAD, err := crypto.CAEADSeal(kek, "ak", wrapAD(1, akKid), seq(0x80, 32))
	if err != nil {
		return nil, err
	}
	neg := []struct {
		name, label string
		kek, ad, w  []byte
	}{
		{"wrong epoch", "ak", kek, wrapAD(2, akKid), first},
		{"wrong ak_kid", "ak", kek, wrapAD(1, seq(0xb1, 16)), first},
		{"wrong label", "tk", kek, wrapAD(1, akKid), first},
		{"wrong kek", "ak", seq(0x41, crypto.KeySize), wrapAD(1, akKid), first},
		{"caead ciphertext is not a wrap", "ak", kek, wrapAD(1, akKid), asCAEAD},
	}
	for _, n := range neg {
		_, err := crypto.Unwrap(n.kek, n.label, n.ad, n.w)
		v, err := negative(n.name, map[string]string{"kek": h(n.kek), "label": n.label, "ad": h(n.ad), "wrapped": h(n.w)}, err)
		if err != nil {
			return nil, err
		}
		f.Vectors = append(f.Vectors, v)
	}
	return f, nil
}
