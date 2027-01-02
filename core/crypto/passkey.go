package crypto

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
)

// Keys of the passkeys that items hold (spec/29 PA-2, PA-3): PKCS#8 DER, ECDSA on P-256 (ES256) or Ed25519 (EdDSA).
// New ones are always P-256. Everything else of WebAuthn is in core/webauthn.

const (
	// MaxPasskeyKey bounds a passkey private key (PKCS#8), as the item schema does (04 IT-12).
	MaxPasskeyKey = 512
	// PasskeyPublicSize is the size of the public key of GeneratePasskey (SubjectPublicKeyInfo of a P-256 key); its
	// last 64 bytes are the coordinates x and y.
	PasskeyPublicSize = 91
	maxPasskeySig     = 72 // ES256 in DER: two integers of at most 33 bytes; Ed25519 has 64
)

// ErrPasskeyKey reports a passkey private key that is not a PKCS#8 P-256 or Ed25519 key.
const ErrPasskeyKey Error = "crypto: unsupported passkey private key" //nolint:gosec // G101: an error message

// GeneratePasskey returns a new P-256 key as PKCS#8 and its public key as SubjectPublicKeyInfo.
func GeneratePasskey() (key Secret, public []byte) {
	public = make([]byte, PasskeyPublicSize)
	Erase(func() { // MH-1, MH-2: the private key is allocated inside, the public key outside
		k := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
		key = must(x509.MarshalPKCS8PrivateKey(k))
		copy(public, must(x509.MarshalPKIXPublicKey(k.Public())))
	})
	return key, public
}

// CheckPasskeyKey accepts the private key of a passkey: PKCS#8 of a P-256 or Ed25519 key, at most MaxPasskeyKey bytes
// (PA-2, IE-9, IE-13).
func CheckPasskeyKey(der []byte) error {
	_, err := parsePasskey(der)
	return err
}

// SignPasskey signs msg with a key that CheckPasskeyKey accepts: ES256 (SHA-256, signature in DER) or EdDSA.
func SignPasskey(key Secret, msg []byte) ([]byte, error) {
	sig, n := make([]byte, maxPasskeySig), 0
	var err error
	Erase(func() { // MH-1, MH-2
		var k crypto.Signer
		if k, err = parsePasskey(key); err != nil {
			return
		}
		n = copy(sig, signPasskey(k, msg))
	})
	if err != nil {
		return nil, err
	}
	return sig[:n], nil
}

func signPasskey(k crypto.Signer, msg []byte) []byte {
	if ed, ok := k.(ed25519.PrivateKey); ok {
		return ed25519.Sign(ed, msg)
	}
	sum := sha256.Sum256(msg)
	return must(k.Sign(rand.Reader, sum[:], crypto.SHA256))
}

func parsePasskey(der []byte) (crypto.Signer, error) {
	if len(der) > MaxPasskeyKey {
		return nil, ErrPasskeyKey
	}
	k, _ := x509.ParsePKCS8PrivateKey(der) // nil on failure: the last return
	switch p := k.(type) {
	case *ecdsa.PrivateKey:
		if p.Curve == elliptic.P256() {
			return p, nil
		}
	case ed25519.PrivateKey:
		return p, nil
	}
	return nil, ErrPasskeyKey
}
