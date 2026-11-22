package testvectors

import (
	"github.com/WayneNani/symbolon/core/crypto"
)

func verifySession(pub []byte, label string, msg, sig []byte) error {
	p, err := crypto.ParseSessionPublicKey(pub)
	if err != nil {
		return err
	}
	return crypto.VerifySession(p, label, msg, sig)
}

func genSessionSig() (*File, error) {
	f := &File{Construction: "session-sig", Spec: "01 §6.1; 05 §17; labels 01 §13",
		Notes: "Ed25519-only session signatures for server requests: m = LABEL(\"session-sig\") || len16(label) || " +
			"label || H(msg); Ed25519 (RFC 8032) over m. seed is the 32-byte Ed25519 seed. Public keys are " +
			"parsed strictly (canonical, not of small order); S must be canonical."}
	seed := seq(0x40, crypto.SessionSeedSize)
	k, err := crypto.SessionKeyFromSeed(seed)
	if err != nil {
		return nil, err
	}
	other, err := crypto.SessionKeyFromSeed(seq(0x80, crypto.SessionSeedSize))
	if err != nil {
		return nil, err
	}
	proof := mustCBOR(map[string]any{"v": uint64(1), "procedure": "/symbolon.v1.AccountService/GetAccountLog",
		"token": seq(0x01, 32), "time": uint64(1800000000), "nonce": seq(0x10, 16), "body": seq(0x20, 32)})
	pub := k.Public().Bytes()
	var sig []byte
	for _, p := range []struct {
		name, label string
		msg         []byte
	}{
		{"request proof", "server-request", proof},
		{"empty message", "server-request", []byte{}},
	} {
		s, err := k.Sign(p.label, p.msg)
		if err != nil {
			return nil, err
		}
		if sig == nil {
			sig = s
		}
		f.Vectors = append(f.Vectors, Vector{
			Name:   p.name,
			Input:  map[string]string{"seed": h(seed), "public_key": h(pub), "label": p.label, "msg": h(p.msg)},
			Output: map[string]string{"sig": h(s)},
			Valid:  true,
		})
	}
	identity := append([]byte{0x01}, make([]byte, 31)...)
	neg := []struct {
		name, label string
		pub, msg    []byte
		sig         []byte
	}{
		{"session: label confusion", "server-signin", pub, proof, sig},
		{"session: modified message", "server-request", pub, append(proof, 0), sig},
		{"session: wrong key", "server-request", other.Public().Bytes(), proof, sig},
		{"session: signature modified", "server-request", pub, proof, flip(sig, 0)},
		{"session: S not canonical", "server-request", pub, proof, addL(sig)},
		{"session: signature truncated", "server-request", pub, proof, sig[:63]},
		{"session: small-order public key", "server-request", identity, proof, sig},
	}
	for _, n := range neg {
		v, err := negative(n.name, map[string]string{"public_key": h(n.pub), "label": n.label, "msg": h(n.msg), "sig": h(n.sig)},
			verifySession(n.pub, n.label, n.msg, n.sig))
		if err != nil {
			return nil, err
		}
		f.Vectors = append(f.Vectors, v)
	}
	return f, nil
}
