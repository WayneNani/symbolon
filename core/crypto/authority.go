package crypto

import (
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/mlkem"
	"fmt"
)

// Authority seed layout (A9, spec 01 §7). The same 176-byte seed format backs derived authorities (PRF passkeys,
// recovery codes) and random key holders (device authorities, identity epochs, machines), so a holder can store its
// private keys as one Secret (wrap/authority, wrap/identity).
const (
	// AuthoritySeedSize is the size of the okm / seed from which all private keys of an authority are built.
	AuthoritySeedSize = 176
	// MinAuthoritySecret is the shortest secret DeriveAuthorityKeys accepts (128 bits).
	MinAuthoritySecret = 16

	edSeedEnd    = 32 // okm[0:32]: Ed25519 seed
	mldsaSeedEnd = 64 // okm[32:64]: ML-DSA seed; the rest is the generation's KEM seed (suite.kemKey)
	// mlkemSeedSize is the size of the ML-KEM seed (d ‖ z) that starts the KEM seed, okm[64:128]; the curve's private
	// key follows (generation 1: P-384, okm[128:176]).
	mlkemSeedSize = mlkem.SeedSize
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

// GenerateAuthorityKeys creates a generation-1 authority with random keys (devices). The keys are built from a
// random 176-byte seed in the A9 layout; Seed returns it for encrypted storage.
func GenerateAuthorityKeys() *AuthorityKeys {
	var seed Secret
	Erase(func() { seed = randomBytes(AuthoritySeedSize) }) // MH-1: the seed is erased when it is freed
	return must(authorityFromSeed(gen1, seed))
}

// GenerateAuthorityKeysOf creates an authority of generation g with random keys from a random seed of that
// generation's size (AuthoritySeedSizeOf). A generation this build does not implement is ErrGeneration.
func GenerateAuthorityKeysOf(g uint64) (*AuthorityKeys, error) {
	s, err := suiteOf(g)
	if err != nil {
		return nil, err
	}
	var seed Secret
	Erase(func() { seed = randomBytes(s.seedSize) }) // MH-1
	return authorityFromSeed(s, seed)
}

// DeriveAuthorityKeys derives generation-1 authority keys deterministically from a secret (A9):
// okm = HKDF(ikm = secret, salt = authorityID, info = LABEL("authority-seed"), L = 176).
// secret must be at least MinAuthoritySecret bytes.
func DeriveAuthorityKeys(secret Secret, authorityID []byte) (*AuthorityKeys, error) {
	return DeriveAuthorityKeysOf(Generation, secret, authorityID)
}

// DeriveAuthorityKeysOf derives the authority keys of generation g from a secret: okm = HKDF(ikm = secret, salt =
// authorityID, info = LABEL_g("authority-seed"), L = the generation's seed size). The label is the generation's own
// (GN-7), so one secret gives unrelated keys in two generations. A generation this build does not implement is
// ErrGeneration, a secret shorter than MinAuthoritySecret ErrKeySize.
func DeriveAuthorityKeysOf(g uint64, secret Secret, authorityID []byte) (*AuthorityKeys, error) {
	s, err := suiteOf(g)
	if err != nil {
		return nil, err
	}
	if len(secret) < MinAuthoritySecret {
		return nil, ErrKeySize
	}
	return authorityFromSeed(s, hkdfKey(secret, authorityID, s.label(labelAuthoritySeed), s.seedSize))
}

// AuthorityKeysFromSeed rebuilds a generation-1 authority from the 176-byte seed returned by Seed.
func AuthorityKeysFromSeed(seed Secret) (*AuthorityKeys, error) {
	return AuthorityKeysFromSeedOf(Generation, seed)
}

// AuthorityKeysFromSeedOf rebuilds an authority of generation g from the seed returned by Seed. The caller takes g
// from the bundle the seed must yield (its record in a log) and compares the kids afterwards. A generation this
// build does not implement is ErrGeneration, a seed of another size than the generation's or with a curve scalar out of
// range ErrKeySize.
func AuthorityKeysFromSeedOf(g uint64, seed Secret) (*AuthorityKeys, error) {
	s, err := suiteOf(g)
	if err != nil {
		return nil, err
	}
	if len(seed) != s.seedSize {
		return nil, ErrKeySize
	}
	return authorityFromSeed(s, clone(seed))
}

// authorityFromSeed builds all keys of generation s from a seed of s.seedSize bytes that the caller owns.
// The private keys are expanded inside Erase (MH-1): the expansion's temporaries are erased at once, and the
// expanded keys, allocated there, are erased when the AuthorityKeys are freed. The public bundle is parsed outside.
// It fails only as kemKey does.
func authorityFromSeed(s *suite, seed Secret) (*AuthorityKeys, error) {
	k := &AuthorityKeys{seed: seed}
	var enc []byte
	var err error
	Erase(func() {
		if k.kem, err = s.kemKey(seed[mldsaSeedEnd:]); err != nil {
			return
		}
		k.ed = ed25519.NewKeyFromSeed(seed[:edSeedEnd])
		k.ml = must(mldsa.NewPrivateKey(s.mldsa, seed[edSeedEnd:mldsaSeedEnd]))
		enc = encodeBundle(s.g, k.ed.Public().(ed25519.PublicKey), k.ml.PublicKey().Bytes(), k.kem.PublicKey().Bytes())
	})
	if err != nil {
		return nil, err
	}
	k.bundle = must(ParseBundle(enc))
	return k, nil
}

// Seed returns a copy of the seed (176 bytes in generation 1). Store it only encrypted (Wrap).
func (k *AuthorityKeys) Seed() Secret { return clone(k.seed) }

// Generation returns the generation of the authority's keys (GN-1).
func (k *AuthorityKeys) Generation() uint64 { return k.bundle.Generation() }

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

// WrapAuthority wraps the seed of keys under kek (Wrap with label and ad) in the generation of the keys, so that the
// wrap names the generation of the seed inside it (GN-1, 28 CM-19): the reader rebuilds the keys with
// UnwrapAuthority without knowing their generation beforehand (a device before its sign-in).
func WrapAuthority(kek Secret, label string, ad []byte, keys *AuthorityKeys) ([]byte, error) {
	return WrapOf(keys.Generation(), kek, label, ad, keys.seed)
}

// UnwrapAuthority reverses WrapAuthority: it unwraps the seed and rebuilds the keys in the generation the wrap names.
// A seed of another size than that generation's or with a curve scalar out of range is ErrKeySize; every other failure
// is Unwrap's.
func UnwrapAuthority(kek Secret, label string, ad, wrapped []byte) (*AuthorityKeys, error) {
	seed, err := Unwrap(kek, label, ad, wrapped)
	if err != nil {
		return nil, err
	}
	defer seed.Wipe()
	return AuthorityKeysFromSeedOf(uint64(wrapped[0]), seed) // a wrap that opened has its generation byte
}
