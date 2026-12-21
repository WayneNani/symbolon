package crypto

// Wipe clears the seed and the Ed25519 private key of k and drops its ML-DSA and ML-KEM private keys, which are
// opaque values of the standard library that cannot be cleared in place (best effort, 01 §2: Go may have copied
// them). Afterwards k must not sign or open anything; Bundle and Kid keep working. Wipe of nil does nothing.
func (k *AuthorityKeys) Wipe() {
	if k == nil {
		return
	}
	k.seed.Wipe()
	clear(k.ed)
	k.ml, k.kem = nil, nil
}
