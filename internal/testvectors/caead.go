package testvectors

import (
	"bytes"

	"github.com/WayneNani/symbolon/core/crypto"
)

// Fixed identifiers (id = bytes(16), spec 01 §12 EN-3).
var (
	accountID   = seq(0xa0, 16)
	authorityID = seq(0xb0, 16)
	vaultID     = seq(0xc0, 16)
	itemID      = seq(0xd0, 16)
	attachID    = seq(0xe0, 16)
	ikKid       = seq(0xf0, 16)
)

// g is the length of the generation byte in front of CAEAD and CAEAD-GCM outputs (01 §1.1).
const g = crypto.GenerationSize

// withGeneration returns a copy of a CAEAD or CAEAD-GCM output with the generation byte set to gen.
func withGeneration(sealed []byte, gen byte) []byte {
	c := bytes.Clone(sealed)
	c[0] = gen
	return c
}

// chunkAD is the AD of label "attachment-chunk" (02 §11): {vault, item, attachment, index, last}. Chunks are bound
// to the attachment id, not to an item revision (OI-23).
func chunkAD(index uint64, last bool) []byte {
	return mustCBOR(map[string]any{"vault": vaultID, "item": itemID, "attachment": attachID, "index": index,
		"last": last})
}

// authorityNameAD is the AD of label "authority-name" (02 §11): {account, authority, epoch}.
func authorityNameAD(epoch uint64) []byte {
	return mustCBOR(map[string]any{"account": accountID, "authority": authorityID, "epoch": epoch})
}

func genCAEAD() (*File, error) {
	f := &File{Construction: "caead", Spec: "01 §3 (A2); AD schemas 02 §11",
		Notes: "sealed = g(1) || nonce(24) || commitment(32) || ct; g is the generation byte 0x01 (01 §1.1) and enters " +
			"the HKDF info LABEL(\"caead\") || g || len16(label) || label || H(ad); ct includes the 16-byte Poly1305 " +
			"tag; ad is the canonical CBOR of the AD map of the label (02 §11)"}
	key := seq(0x00, crypto.KeySize)
	pos := []struct {
		name, label string
		ad, pt      []byte
	}{
		{"attachment chunk", "attachment-chunk", chunkAD(0, false), bytes.Repeat([]byte{0x5a}, 300)},
		{"last attachment chunk, empty", "attachment-chunk", chunkAD(1, true), []byte{}},
		{"authority name", "authority-name", authorityNameAD(2), []byte("Laptop web-01")},
		{"client state", "client-state", mustCBOR(map[string]any{"holder": authorityID, "file": "state", "counter": uint64(17)}), []byte("state")},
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
			Input: map[string]string{"key": h(key), "label": p.label, "ad": h(p.ad), "nonce": h(sealed[g : g+crypto.NonceSize]), "pt": h(p.pt)},
			Output: map[string]string{
				"commitment": h(sealed[g+crypto.NonceSize : g+crypto.NonceSize+crypto.CommitmentSize]),
				"ct":         h(sealed[g+crypto.NonceSize+crypto.CommitmentSize:]),
				"sealed":     h(sealed),
			},
			Valid: true,
		})
	}
	ad := chunkAD(0, false)
	neg := []struct {
		name, label string
		key, ad     []byte
		sealed      []byte
	}{
		{"wrong key", "attachment-chunk", seq(0x01, crypto.KeySize), ad, basic},
		{"wrong label", "item", key, ad, basic},
		{"modified ad: chunk index", "attachment-chunk", key, chunkAD(1, false), basic},
		{"modified ad: last flag (truncation attack)", "attachment-chunk", key, chunkAD(0, true), basic},
		{"unknown generation", "attachment-chunk", key, ad, withGeneration(basic, 2)},
		{"modified nonce", "attachment-chunk", key, ad, flip(basic, g)},
		{"modified commitment", "attachment-chunk", key, ad, flip(basic, g+crypto.NonceSize)},
		{"modified ciphertext", "attachment-chunk", key, ad, flip(basic, g+crypto.NonceSize+crypto.CommitmentSize)},
		{"modified tag", "attachment-chunk", key, ad, flip(basic, -1)},
		{"truncated by one byte", "attachment-chunk", key, ad, basic[:len(basic)-1]},
		{"appended byte", "attachment-chunk", key, ad, append(bytes.Clone(basic), 0)},
		{"shorter than overhead", "attachment-chunk", key, ad, basic[:crypto.Overhead-1]},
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

// wrapAKAD is the AD of "wrap/ak" (02 §11): {account, authority, epoch}.
func wrapAKAD(account, authority []byte, epoch uint64) []byte {
	return mustCBOR(map[string]any{"account": account, "authority": authority, "epoch": epoch})
}

// wrapTKAD is the AD of "wrap/tk" (02 §11, TK-2): {account, ak_epoch, vault, epoch}.
func wrapTKAD(akEpoch, epoch uint64) []byte {
	return mustCBOR(map[string]any{"account": accountID, "ak_epoch": akEpoch, "vault": vaultID, "epoch": epoch})
}

func genWrap() (*File, error) {
	f := &File{Construction: "wrap", Spec: "01 §5 (A3); labels and AD schemas 02 §11",
		Notes: "Wrap(kek, label, ad, key) = CAEAD.Seal(kek, \"wrap/\" || label, ad, key), so wrapped starts with the " +
			"generation byte 0x01 like caead.json; label is given without the " +
			"\"wrap/\" prefix; ad is the canonical CBOR of the AD map of 02 §11"}
	kekDev := seq(0x40, crypto.KeySize) // KEK_dev
	ak1 := seq(0x80, 32)                // AK of epoch 1
	ak2 := seq(0x90, 32)                // AK of epoch 2
	ikAD := func(epoch uint64, kid []byte) []byte {
		return mustCBOR(map[string]any{"vault": vaultID, "item": itemID, "rev": uint64(3), "epoch": epoch, "ik_kid": kid})
	}
	attAD := func(item []byte) []byte {
		return mustCBOR(map[string]any{"vault": vaultID, "item": item, "attachment": attachID})
	}
	identityAD := func(epoch uint64) []byte {
		return mustCBOR(map[string]any{"account": accountID, "epoch": epoch, "identity": seq(0x20, 32)})
	}
	// Each label of 02 §11 with one AD field changed (badField/badAD) for its negative vector.
	pos := []struct {
		name, label string
		kek, ad     []byte
		key         []byte
		badField    string
		badAD       []byte
	}{
		{"ak cached under device kek", "ak", kekDev, wrapAKAD(accountID, authorityID, 1), ak1,
			"epoch", wrapAKAD(accountID, authorityID, 2)},
		{"device authority seed under device kek", "authority", kekDev, mustCBOR(map[string]any{"authority": authorityID}),
			seq(0x10, crypto.AuthoritySeedSize), "authority", mustCBOR(map[string]any{"authority": seq(0xb1, 16)})},
		{"previous ak in the ak history chain", "ak-prev", ak2, mustCBOR(map[string]any{"account": accountID, "epoch": uint64(1)}),
			ak1, "epoch", mustCBOR(map[string]any{"account": accountID, "epoch": uint64(2)})},
		{"identity seed under ak", "identity", ak1, identityAD(1), seq(0x30, crypto.AuthoritySeedSize), "epoch", identityAD(2)},
		{"tk in the keyring", "tk", ak1, wrapTKAD(1, 4), seq(0x50, 32), "ak_epoch", wrapTKAD(2, 4)},
		{"ik in the item blob", "ik", seq(0x50, 32), ikAD(4, ikKid), seq(0x60, 32), "ik_kid", ikAD(4, seq(0xf1, 16))},
		{"attachment key under ik", "att", seq(0x60, 32), attAD(itemID), seq(0x70, 32), "item", attAD(seq(0xd1, 16))},
	}
	wrapped := map[string][]byte{}
	var schemaNeg []Vector
	for _, p := range pos {
		w, err := crypto.Wrap(p.kek, p.label, p.ad, p.key)
		if err != nil {
			return nil, err
		}
		wrapped[p.label] = w
		f.Vectors = append(f.Vectors, Vector{
			Name:   p.name,
			Input:  map[string]string{"kek": h(p.kek), "label": p.label, "ad": h(p.ad), "nonce": h(w[g : g+crypto.NonceSize]), "key": h(p.key)},
			Output: map[string]string{"wrapped": h(w)},
			Valid:  true,
		})
		name := "wrap/" + p.label + ": wrong " + p.badField
		_, err = crypto.Unwrap(p.kek, p.label, p.badAD, w)
		v, err := negative(name, map[string]string{"kek": h(p.kek), "label": p.label, "ad": h(p.badAD), "wrapped": h(w)}, err)
		if err != nil {
			return nil, err
		}
		v.Rule = "CA-3"
		schemaNeg = append(schemaNeg, v)
	}
	f.Vectors = append(f.Vectors, schemaNeg...)
	asCAEAD, err := crypto.CAEADSeal(kekDev, "ak", wrapAKAD(accountID, authorityID, 1), ak1)
	if err != nil {
		return nil, err
	}
	akAD := wrapAKAD(accountID, authorityID, 1)
	neg := []struct {
		name, label string
		kek, ad, w  []byte
	}{
		{"wrap/ak: other authority", "ak", kekDev, wrapAKAD(accountID, seq(0xb1, 16), 1), wrapped["ak"]},
		{"wrap/ak: other account", "ak", kekDev, wrapAKAD(seq(0xa1, 16), authorityID, 1), wrapped["ak"]},
		{"wrap/ak: wrong kek", "ak", seq(0x41, crypto.KeySize), akAD, wrapped["ak"]},
		{"wrap/ak opened as wrap/ak-prev", "ak-prev", kekDev, akAD, wrapped["ak"]},
		{"wrap/tk: wrong vault epoch", "tk", ak1, wrapTKAD(1, 5), wrapped["tk"]},
		{"wrap/tk: under the next ak", "tk", ak2, wrapTKAD(1, 4), wrapped["tk"]},
		{"caead ciphertext with label ak is not a wrap/ak", "ak", kekDev, akAD, asCAEAD},
		{"wrap/ak: unknown generation", "ak", kekDev, akAD, withGeneration(wrapped["ak"], 2)},
	}
	for _, n := range neg {
		_, err := crypto.Unwrap(n.kek, n.label, n.ad, n.w)
		v, err := negative(n.name, map[string]string{"kek": h(n.kek), "label": n.label, "ad": h(n.ad), "wrapped": h(n.w)}, err)
		if err != nil {
			return nil, err
		}
		v.Rule = "CA-3"
		if v.Error == ErrorNames[crypto.ErrGeneration] {
			v.Rule = "CA-2"
		}
		f.Vectors = append(f.Vectors, v)
	}
	return f, nil
}
