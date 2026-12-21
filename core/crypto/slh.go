package crypto

import (
	"bytes"

	"github.com/cloudflare/circl/sign/slhdsa"
)

// SLH-DSA-SHAKE-128s (FIPS 205) for the hybrid signatures of the update channel only (spec/01 §1, spec/16 §10):
// pure mode, the namespace as context, deterministic signing (opt_rand = PK.seed). The algorithm is
// github.com/cloudflare/circl/sign/slhdsa (pinned, imported only here; docs/entscheidungen.md 2026-12-21); this file
// fixes the parameter set, the variant and the key encodings, and runs the key operations inside Erase (MH-1).
const (
	SLHSeedSize       = 3 * slhN // SK.seed ‖ SK.prf ‖ PK.seed, the input of SLHKeyFromSeed
	SLHPublicKeySize  = 2 * slhN // PK.seed ‖ PK.root
	SLHPrivateKeySize = 4 * slhN // SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root
	SLHSignatureSize  = 7856     // R ‖ SIG_FORS ‖ SIG_HT
	slhN              = 16       // n of SHAKE-128s
	slhID             = slhdsa.SHAKE_128s
)

// ErrSLHFault is returned by SLHSign when a fresh signature does not verify under the key's own public key: a fault
// during signing or a private key whose PK.root does not belong to its seeds (spec/16 PQ-8). The signature is dropped.
const ErrSLHFault Error = "crypto: SLH-DSA signature failed its own verification"

// SLHKeyFromSeed derives an SLH-DSA key pair from SK.seed ‖ SK.prf ‖ PK.seed (spec/16 PQ-1; FIPS 205
// slh_keygen_internal). circl draws the three seeds in this order from its reader (TestSLHSeedOrder). The private key
// is returned as a Secret; the caller wipes it. A seed of another length is ErrKeySize.
func SLHKeyFromSeed(seed []byte) (pub []byte, priv Secret, err error) {
	if len(seed) != SLHSeedSize {
		return nil, nil, ErrKeySize
	}
	pub = make([]byte, SLHPublicKeySize) // MH-2: the public key in the caller's memory
	Erase(func() {
		// The reader holds exactly the three seeds, so key generation cannot fail; PK.seed ‖ PK.root is written at
		// its final size.
		raw := must(must(slhKeyGen(seed)).MarshalBinary())
		copy(pub, raw)
		priv = make(Secret, SLHPrivateKeySize)
		copy(priv, seed[:2*slhN])
		copy(priv[2*slhN:], raw)
	})
	return pub, priv, nil
}

// slhKeyGen runs slh_keygen_internal on the seeds circl reads from seed in order; a seed shorter than the three seeds
// is an error of the reader.
func slhKeyGen(seed []byte) (slhdsa.PublicKey, error) {
	pk, _, err := slhdsa.GenerateKey(bytes.NewReader(seed), slhID)
	return pk, err
}

// SLHSign signs msg in namespace ns inside Erase (MH-1), deterministically. It verifies the signature before it
// returns it (spec/16 PQ-8): ErrSLHFault. A private key of another length is ErrKeySize; a namespace longer than 255
// bytes is an error of circl.
func SLHSign(priv Secret, ns string, msg []byte) ([]byte, error) {
	if len(priv) != SLHPrivateKeySize {
		return nil, ErrKeySize
	}
	sig := make([]byte, SLHSignatureSize) // MH-2
	var err error
	Erase(func() { err = slhSign(sig, priv, ns, msg) })
	if err != nil {
		return nil, err
	}
	return sig, nil
}

// slhSign signs into out (SLHSignatureSize bytes) with a private key of SLHPrivateKeySize bytes.
func slhSign(out []byte, priv Secret, ns string, msg []byte) error {
	sk := slhdsa.PrivateKey{ID: slhID}
	must(true, sk.UnmarshalBinary(priv)) // fails only on the length checked by SLHSign
	m := slhdsa.NewMessage(msg)
	sig, err := slhdsa.SignDeterministic(&sk, m, []byte(ns))
	if err != nil {
		return err
	}
	pk := sk.PublicKey()
	if !slhdsa.Verify(&pk, m, sig, []byte(ns)) {
		return ErrSLHFault
	}
	copy(out, sig)
	return nil
}

// VerifySLH reports whether sig is a valid SLH-DSA signature of msg in namespace ns by pub. A public key or a
// signature of another length is invalid.
func VerifySLH(pub []byte, ns string, msg, sig []byte) bool {
	pk := slhdsa.PublicKey{ID: slhID}
	if pk.UnmarshalBinary(pub) != nil {
		return false
	}
	return slhdsa.Verify(&pk, slhdsa.NewMessage(msg), sig, []byte(ns))
}
