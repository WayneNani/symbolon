package testvectors

import (
	"bytes"
	"math/big"
	"slices"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
)

// sigParts is the CBOR signature container {g, ed, ml}, decoded here independently of package crypto.
type sigParts struct {
	G  uint64 `cbor:"g"`
	Ed []byte `cbor:"ed"`
	ML []byte `cbor:"ml"`
}

type sigExtra struct {
	G  uint64 `cbor:"g"`
	Ed []byte `cbor:"ed"`
	ML []byte `cbor:"ml"`
	V  uint64 `cbor:"v"`
}

// sigNoGen is a signature container without the generation field g.
type sigNoGen struct {
	Ed []byte `cbor:"ed"`
	ML []byte `cbor:"ml"`
}

func parts(sig *crypto.Signature) sigParts {
	var p sigParts
	if err := cbor.Unmarshal(sig.Bytes(), &p); err != nil {
		panic(err)
	}
	return p
}

func verifyBytes(bundle []byte, label string, msg, sig []byte) error {
	b, err := crypto.ParseBundle(bundle)
	if err != nil {
		return err
	}
	s, err := crypto.ParseSignature(sig)
	if err != nil {
		return err
	}
	return crypto.Verify(b, label, msg, s)
}

func genSign() (*File, error) {
	f := &File{Construction: "sign", Spec: "01 §6 (A4, A5); labels 01 §13",
		Notes: "sig = {g, ed, ml} with the generation g = 1 (01 §1.1); m = LABEL(\"sig\") || g || len16(label) || " +
			"label || H(msg) with g as one byte 0x01; Ed25519 and ML-DSA-65 (context \"symbolon/v1\") " +
			"both sign m. ML-DSA signing is hedged, so sig_ml is only verified, never recomputed; sig_ed is " +
			"deterministic. seed is the 160-byte authority seed (A9 layout)."}
	alice, bob := authority("alice"), authority("bob")
	entry := mustCBOR(map[string]any{"log": seq(0x01, 16), "seq": uint64(1), "type": "add-authority"})
	head := mustCBOR(map[string]any{"vault": seq(0x02, 16), "seq": uint64(9)})
	vaultEntry := mustCBOR(map[string]any{"log": seq(0x03, 16), "seq": uint64(2), "type": "grant"})
	pos := []struct {
		name, label string
		msg         []byte
	}{
		{"account log entry", "log/account", entry},
		{"vault log entry", "log/vault", vaultEntry},
		{"vault head", "vault-head", head},
		{"empty message", "item", []byte{}},
	}
	var sigEntry *crypto.Signature
	for _, p := range pos {
		sig, err := alice.Sign(p.label, p.msg)
		if err != nil {
			return nil, err
		}
		if sigEntry == nil {
			sigEntry = sig
		}
		f.Vectors = append(f.Vectors, Vector{
			Name:   p.name,
			Input:  map[string]string{"seed": h(alice.Seed()), "bundle": h(alice.Bundle().Bytes()), "label": p.label, "msg": h(p.msg)},
			Output: map[string]string{"sig": h(sig.Bytes()), "sig_ed": h(parts(sig).Ed)},
			Valid:  true,
		})
	}
	sigBob, err := bob.Sign("log/account", entry)
	if err != nil {
		return nil, err
	}
	pa, pb := parts(sigEntry), parts(sigBob)
	ab, bb := alice.Bundle().Bytes(), bob.Bundle().Bytes()
	good := sigEntry.Bytes()
	neg := []struct {
		name, label string
		bundle      []byte
		msg, sig    []byte
	}{
		{"label confusion: account log signature as vault log signature", "log/vault", ab, entry, good},
		{"label confusion: log entry as vault head", "vault-head", ab, entry, good},
		{"label prefix", "log/accoun", ab, entry, good},
		{"modified message", "log/account", ab, append(bytes.Clone(entry), 0), good},
		{"wrong signer bundle", "log/account", bb, entry, good},
		{"ed25519 part from other signer", "log/account", ab, entry, mustCBOR(sigParts{G: 1, Ed: pb.Ed, ML: pa.ML})},
		{"ml-dsa part from other signer", "log/account", ab, entry, mustCBOR(sigParts{G: 1, Ed: pa.Ed, ML: pb.ML})},
		{"ed25519 part modified", "log/account", ab, entry, mustCBOR(sigParts{G: 1, Ed: flip(pa.Ed, 0), ML: pa.ML})},
		{"ed25519 S not canonical", "log/account", ab, entry, mustCBOR(sigParts{G: 1, Ed: addL(pa.Ed), ML: pa.ML})},
		{"ml-dsa part modified", "log/account", ab, entry, mustCBOR(sigParts{G: 1, Ed: pa.Ed, ML: flip(pa.ML, 100)})},
		{"ml-dsa part missing", "log/account", ab, entry, mustCBOR(sigParts{G: 1, Ed: pa.Ed, ML: []byte{}})},
		{"ed25519 part truncated", "log/account", ab, entry, mustCBOR(sigParts{G: 1, Ed: pa.Ed[:63], ML: pa.ML})},
		{"unknown field in container", "log/account", ab, entry, mustCBOR(sigExtra{G: 1, Ed: pa.Ed, ML: pa.ML, V: 1})},
		{"signature of an unknown generation", "log/account", ab, entry, mustCBOR(sigParts{G: 2, Ed: pa.Ed, ML: pa.ML})},
		{"generation field missing", "log/account", ab, entry, mustCBOR(sigNoGen{Ed: pa.Ed, ML: pa.ML})},
	}
	for _, n := range neg {
		err := verifyBytes(n.bundle, n.label, n.msg, n.sig)
		v, err := negative(n.name, map[string]string{"bundle": h(n.bundle), "label": n.label, "msg": h(n.msg), "sig": h(n.sig)}, err)
		if err != nil {
			return nil, err
		}
		f.Vectors = append(f.Vectors, v)
	}
	return f, nil
}

// addL returns the Ed25519 signature with S replaced by S + L (same value mod L, not canonical).
func addL(sig []byte) []byte {
	l, _ := new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)
	s := new(big.Int).SetBytes(reversed(sig[32:]))
	s.Add(s, l)
	return append(bytes.Clone(sig[:32]), reversed(s.FillBytes(make([]byte, 32)))...)
}

// reversed returns b in reverse byte order (little-endian <-> big-endian).
func reversed(b []byte) []byte {
	r := bytes.Clone(b)
	slices.Reverse(r)
	return r
}
