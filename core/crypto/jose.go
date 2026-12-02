package crypto

import (
	stdcrypto "crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"math/big"
)

// Verification keys of OIDC ID tokens (spec/22-broker.md BR-16, BR-17, BR-20): JSON Web Keys of the types RSA
// (RS256, RSASSA-PKCS1-v1_5 with SHA-256) and EC P-256 (ES256, RFC 7518 §3.4). core/oidc decodes the key set and
// the token for the IdP policy and the broker alike (spec/24 IP-10); this file builds the keys from their decoded members and verifies JWS signatures. No other JOSE
// algorithm exists here: symmetric algorithms (HS*), RSA-PSS and "none" cannot be expressed, so a public key can
// never be used as an HMAC secret.

// JWS algorithms of BR-16.
const (
	JWSAlgRS256 = "RS256"
	JWSAlgES256 = "ES256"
)

// Bounds of JWK keys (BR-20).
const (
	// MinJWKRSABits and MaxJWKRSABits bound the RSA modulus.
	MinJWKRSABits = 2048
	MaxJWKRSABits = 8192
	// JWKP256Coordinate is the length of an EC P-256 coordinate.
	JWKP256Coordinate = 32
	// JWSES256Signature is the length of an ES256 signature (r ‖ s).
	JWSES256Signature = 2 * JWKP256Coordinate
)

// jwkRSAExponent is the only accepted RSA public exponent (65537, minimal big-endian octets).
var jwkRSAExponent = []byte{0x01, 0x00, 0x01}

// ErrJWK reports a JWK of a supported type whose members are malformed or outside the bounds of BR-20.
const ErrJWK Error = "crypto: unsupported or malformed JWK"

// JWKKey is a verification key of a JWK set: an RSA key for RS256 or a P-256 key for ES256.
type JWKKey struct {
	alg string
	rsa *rsa.PublicKey
	ec  *ecdsa.PublicKey
}

// ParseJWKRSA returns the RS256 key of the decoded members n (modulus) and e (exponent) of a JWK of type RSA. Both
// are big-endian without leading zero octets (RFC 7518 §6.3.1); e must be 65537 and the modulus odd with 2048 to
// 8192 bits.
func ParseJWKRSA(n, e []byte) (*JWKKey, error) {
	if string(e) != string(jwkRSAExponent) {
		return nil, ErrJWK
	}
	if len(n) == 0 {
		return nil, ErrJWK
	}
	if n[0] == 0 {
		return nil, ErrJWK
	}
	if n[len(n)-1]&1 == 0 {
		return nil, ErrJWK
	}
	m := new(big.Int).SetBytes(n)
	if m.BitLen() < MinJWKRSABits {
		return nil, ErrJWK
	}
	if m.BitLen() > MaxJWKRSABits {
		return nil, ErrJWK
	}
	return &JWKKey{alg: JWSAlgRS256, rsa: &rsa.PublicKey{N: m, E: 65537}}, nil
}

// ParseJWKP256 returns the ES256 key of the decoded coordinates x and y (32 octets each, RFC 7518 §6.2.1.2) of a
// JWK of type EC on the curve P-256. The point must be on the curve.
func ParseJWKP256(x, y []byte) (*JWKKey, error) {
	if len(x) != JWKP256Coordinate {
		return nil, ErrJWK
	}
	// With x of 32 octets, the parser's length check of the 65-octet point fixes y at 32 octets.
	point := append(append([]byte{0x04}, x...), y...)
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil {
		return nil, ErrJWK
	}
	return &JWKKey{alg: JWSAlgES256, ec: pub}, nil
}

// Alg returns the algorithm of the key: JWSAlgRS256 or JWSAlgES256.
func (k *JWKKey) Alg() string { return k.alg }

// VerifyJWS verifies a JWS signature over signingInput (the ASCII bytes header "." payload) with the algorithm alg,
// which must be the key's own algorithm (BR-17: no key confusion). Every failure is ErrSignature.
func (k *JWKKey) VerifyJWS(alg string, signingInput, sig []byte) error {
	if alg != k.alg {
		return ErrSignature
	}
	h := sha256.Sum256(signingInput)
	if k.alg == JWSAlgRS256 {
		return verifyRS256(k.rsa, h[:], sig)
	}
	return verifyES256(k.ec, h[:], sig)
}

func verifyRS256(pub *rsa.PublicKey, h, sig []byte) error {
	if rsa.VerifyPKCS1v15(pub, stdcrypto.SHA256, h, sig) != nil {
		return ErrSignature
	}
	return nil
}

func verifyES256(pub *ecdsa.PublicKey, h, sig []byte) error {
	if len(sig) != JWSES256Signature {
		return ErrSignature
	}
	r := new(big.Int).SetBytes(sig[:JWKP256Coordinate])
	s := new(big.Int).SetBytes(sig[JWKP256Coordinate:])
	if !ecdsa.Verify(pub, h, r, s) {
		return ErrSignature
	}
	return nil
}
