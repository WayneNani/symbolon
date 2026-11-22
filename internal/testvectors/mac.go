package testvectors

import (
	"bytes"

	"github.com/WayneNani/symbolon/core/crypto"
)

func genMAC() (*File, error) {
	f := &File{Construction: "mac", Spec: "01 §2 (draft 1)",
		Notes: "MAC(K, label, msg) = HMAC-SHA-256(K, LABEL(\"mac\") || len16(label) || label || H(msg)); msg is canonical CBOR."}
	key := seq(0x70, crypto.KeySize)
	msg := mustCBOR(map[string]any{"pairing": seq(0x01, 16), "bundle_hash": seq(0x20, 32)})
	tag, err := crypto.MAC(key, "pairing-upload", msg)
	if err != nil {
		return nil, err
	}
	f.Vectors = append(f.Vectors, Vector{Name: "pairing upload",
		Input:  map[string]string{"key": h(key), "label": "pairing-upload", "msg": h(msg)},
		Output: map[string]string{"tag": h(tag)}, Valid: true})
	neg := []struct {
		name, label string
		key, msg    []byte
		tag         []byte
	}{
		{"label confusion", "pairing-confirm", key, msg, tag},
		{"wrong key", "pairing-upload", seq(0x71, crypto.KeySize), msg, tag},
		{"modified message", "pairing-upload", key, append(bytes.Clone(msg), 0), tag},
		{"truncated tag", "pairing-upload", key, msg, tag[:31]},
	}
	for _, n := range neg {
		v, err := negative(n.name, map[string]string{"key": h(n.key), "label": n.label, "msg": h(n.msg), "tag": h(n.tag)},
			crypto.VerifyMAC(n.key, n.label, n.msg, n.tag))
		if err != nil {
			return nil, err
		}
		f.Vectors = append(f.Vectors, v)
	}
	return f, nil
}

func genFingerprint() (*File, error) {
	f := &File{Construction: "fingerprint", Spec: "review-draft0 A14; 01 §11 (draft 1)",
		Notes: "fingerprint = Crockford Base32 of int(x[0:18]) >> 4 (first 140 bits), 7 groups of 4 joined by '-', no checksum."}
	var ones crypto.Kid
	for i := range ones {
		ones[i] = 0xff
	}
	cases := []struct {
		name string
		x    crypto.Kid
	}{
		{"alice kid", authority("alice").Kid()},
		{"bob kid", authority("bob").Kid()},
		{"all ones", ones},
	}
	for _, c := range cases {
		f.Vectors = append(f.Vectors, Vector{Name: c.name, Input: map[string]string{"x": h(c.x[:])},
			Output: map[string]string{"fingerprint": crypto.Fingerprint(c.x)}, Valid: true})
	}
	return f, nil
}
