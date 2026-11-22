package crypto

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/mlkem"
	"fmt"
)

// Authority seed layout (A9, spec 01 §7). The same 160-byte seed format backs derived authorities (PRF passkeys,
// recovery codes) and random key holders (device authorities, identity epochs, machines), so a holder can store its
// private keys as one Secret (wrap/authority, wrap/identity).
const (
	// AuthoritySeedSize is the size of the okm / seed from which all private keys of an authority are built.
	AuthoritySeedSize = 160
	// MinAuthoritySecret is the shortest secret DeriveAuthorityKeys accepts (128 bits).
	MinAuthoritySecret = 16

	edSeedEnd     = 32  // okm[0:32]: Ed25519 seed
	mldsaSeedEnd  = 64  // okm[32:64]: ML-DSA-65 seed
	mlkemSeedEnd  = 128 // okm[64:128]: ML-KEM-768 seed (d ‖ z)
	x25519SeedEnd = 160 // okm[128:160]: X25519 private key
)

// AuthorityKeys holds the private keys of one authority and its public Bundle. It is never printed: String,
// GoString and Format return Redacted.
type AuthorityKeys struct {
	seed   Secret
	ed     ed25519.PrivateKey
	ml     *mldsa.PrivateKey
	kem    hpke.PrivateKey
	bundle *Bundle
}

// GenerateAuthorityKeys creates an authority with random keys (devices). The keys are built from a random
// 160-byte seed in the A9 layout; Seed returns it for encrypted storage.
func GenerateAuthorityKeys() *AuthorityKeys {
	return authorityFromSeed(randomBytes(AuthoritySeedSize))
}

// DeriveAuthorityKeys derives the authority keys deterministically from a secret (A9):
// okm = HKDF(ikm = secret, salt = authorityID, info = LABEL("authority-seed"), L = 160).
// secret must be at least MinAuthoritySecret bytes.
func DeriveAuthorityKeys(secret Secret, authorityID []byte) (*AuthorityKeys, error) {
	if len(secret) < MinAuthoritySecret {
		return nil, ErrKeySize
	}
	return authorityFromSeed(hkdfKey(secret, authorityID, Label(labelAuthoritySeed), AuthoritySeedSize)), nil
}

// AuthorityKeysFromSeed rebuilds an authority from the 160-byte seed returned by Seed.
func AuthorityKeysFromSeed(seed Secret) (*AuthorityKeys, error) {
	if len(seed) != AuthoritySeedSize {
		return nil, ErrKeySize
	}
	return authorityFromSeed(clone(seed)), nil
}

// authorityFromSeed builds all keys from a 160-byte seed that the caller owns.
func authorityFromSeed(seed Secret) *AuthorityKeys {
	ed := ed25519.NewKeyFromSeed(seed[:edSeedEnd])
	ml := must(mldsa.NewPrivateKey(mldsa.MLDSA65(), seed[edSeedEnd:mldsaSeedEnd]))
	dk := must(mlkem.NewDecapsulationKey768(seed[mldsaSeedEnd:mlkemSeedEnd]))
	x := must(ecdh.X25519().NewPrivateKey(seed[mlkemSeedEnd:x25519SeedEnd]))
	kem := must(hpke.NewHybridPrivateKey(dk, x))
	enc := encodeBundle(ed.Public().(ed25519.PublicKey), ml.PublicKey().Bytes(), kem.PublicKey().Bytes())
	return &AuthorityKeys{
		seed:   seed,
		ed:     ed,
		ml:     ml,
		kem:    kem,
		bundle: must(ParseBundle(enc)),
	}
}

// Seed returns a copy of the 160-byte seed. Store it only encrypted (Wrap).
func (k *AuthorityKeys) Seed() Secret { return clone(k.seed) }

// Bundle returns the public key bundle.
func (k *AuthorityKeys) Bundle() *Bundle { return k.bundle }

// Kid returns the kid of the public key bundle.
func (k *AuthorityKeys) Kid() Kid { return k.bundle.kid }

// String returns Redacted.
func (AuthorityKeys) String() string { return Redacted }

// GoString returns Redacted.
func (AuthorityKeys) GoString() string { return Redacted }

// Format writes Redacted for every verb.
func (AuthorityKeys) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(Redacted)) }
