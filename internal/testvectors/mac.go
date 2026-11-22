package testvectors

import (
	"github.com/WayneNani/symbolon/core/crypto"
)

func genMAC() (*File, error) {
	f := &File{Construction: "mac", Spec: "01 §2; pairing 05 §3",
		Notes: "MAC(K, label, msg) = HMAC-SHA-256(K, LABEL(\"mac\") || len16(label) || label || H(msg)); msg is canonical " +
			"CBOR. Where code is given, key = K_p = HKDF(ikm = code, salt = empty, info = LABEL(\"pairing\"), L = 32)."}
	code := hexMust("02f0e1d2c3b4a5968778695a4b3c2d1e0f")
	kp, err := crypto.HKDF(code, nil, crypto.Label("pairing"), 32)
	if err != nil {
		return nil, err
	}
	pid, err := crypto.HKDF(code, nil, crypto.Label("pairing-id"), 16)
	if err != nil {
		return nil, err
	}
	n, e := authority("device-n"), authority("device-e")
	confirm := mustCBOR(map[string]any{
		"pairing": []byte(pid), "account": accountID, "authority": authorityID, "bundle": kid(n), "sender": kid(e),
		"head": map[string]any{"seq": uint64(5), "hash": seq(0x70, 32)}, "envelope": seq(0x33, 32),
	})
	tag, err := crypto.MAC(kp, "pairing-confirm", confirm)
	if err != nil {
		return nil, err
	}
	f.Vectors = append(f.Vectors, Vector{Name: "pairing confirm under K_p",
		Input:  map[string]string{"code": h(code), "key": h(kp), "label": "pairing-confirm", "msg": h(confirm)},
		Output: map[string]string{"tag": h(tag)}, Valid: true})
	otherHead := mustCBOR(map[string]any{
		"pairing": []byte(pid), "account": accountID, "authority": authorityID, "bundle": kid(n), "sender": kid(e),
		"head": map[string]any{"seq": uint64(6), "hash": seq(0x70, 32)}, "envelope": seq(0x33, 32),
	})
	neg := []struct {
		name, label string
		key, msg    []byte
		tag         []byte
	}{
		{"label confusion: confirm tag as upload tag", "pairing-upload", kp, confirm, tag},
		{"wrong pairing key", "pairing-confirm", seq(0x71, crypto.KeySize), confirm, tag},
		{"modified head", "pairing-confirm", kp, otherHead, tag},
		{"truncated tag", "pairing-confirm", kp, confirm, tag[:31]},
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
	f := &File{Construction: "fingerprint", Spec: "01 §11 (A14)",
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
