package crypto

import (
	stdcrypto "crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
)

// RS256Key signs JWS with RS256 (RSASSA-PKCS1-v1_5 with SHA-256, RFC 7518 §3.3): the GitHub App key of the broker's
// agent roles (spec/22 BR-38, BR-42). It is the only RSA signing outside SSH keys, kept here like all RSA and ECDSA
// (docs/engineering.md).
type RS256Key struct{ k *rsa.PrivateKey }

// ErrRS256Key reports a PEM that is not one RSA private key of MinJWKRSABits…MaxJWKRSABits bits.
const ErrRS256Key Error = "crypto: not an RSA private key of 2048…8192 bits"

// ParseRS256Key parses one PEM block "RSA PRIVATE KEY" (PKCS #1, as GitHub issues app keys) or "PRIVATE KEY"
// (PKCS #8 with an RSA key) with a modulus of MinJWKRSABits…MaxJWKRSABits bits; trailing data is refused.
func ParseRS256Key(b []byte) (*RS256Key, error) {
	blk, rest := pem.Decode(b)
	if blk == nil {
		return nil, fmt.Errorf("%w: no PEM block", ErrRS256Key)
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("%w: data after the PEM block", ErrRS256Key)
	}
	k, err := rsaPrivate(blk)
	if err != nil {
		return nil, err
	}
	return NewRS256Key(k)
}

// rsaPrivate decodes the key of a PKCS #1 or PKCS #8 block.
func rsaPrivate(blk *pem.Block) (*rsa.PrivateKey, error) {
	switch blk.Type {
	case "RSA PRIVATE KEY":
		k, err := x509.ParsePKCS1PrivateKey(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: PKCS #1", ErrRS256Key)
		}
		return k, nil
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: PKCS #8", ErrRS256Key)
		}
		r, ok := k.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("%w: not RSA", ErrRS256Key)
		}
		return r, nil
	}
	return nil, fmt.Errorf("%w: PEM type", ErrRS256Key)
}

// NewRS256Key wraps a valid RSA private key of MinJWKRSABits…MaxJWKRSABits bits (tests generate them).
func NewRS256Key(k *rsa.PrivateKey) (*RS256Key, error) {
	bits := k.N.BitLen()
	if bits < MinJWKRSABits {
		return nil, fmt.Errorf("%w: size", ErrRS256Key)
	}
	if bits > MaxJWKRSABits {
		return nil, fmt.Errorf("%w: size", ErrRS256Key)
	}
	if k.Validate() != nil {
		return nil, fmt.Errorf("%w: invalid", ErrRS256Key)
	}
	return &RS256Key{k: k}, nil
}

// SignJWS returns the RS256 signature of a JWS signing input (header "." payload).
func (k *RS256Key) SignJWS(input []byte) []byte {
	h := sha256.Sum256(input)
	return must(rsa.SignPKCS1v15(rand.Reader, k.k, stdcrypto.SHA256, h[:]))
}

// Public returns the key's public half for verification (VerifyJWS with an RS256 JWKKey).
func (k *RS256Key) Public() *JWKKey { return &JWKKey{alg: JWSAlgRS256, rsa: &k.k.PublicKey} }

// String returns Redacted: the key is a private key.
func (RS256Key) String() string { return Redacted }

// GoString returns Redacted.
func (RS256Key) GoString() string { return Redacted }

// Format prints Redacted for every verb.
func (RS256Key) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(Redacted)) }
