package crypto

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
)

// The PIN/UV auth protocols of CTAP 2.1 (§6.5.6 protocol 1, §6.5.7 protocol 2) and the WebAuthn PRF salt (02 PK-2)
// for clients that talk to a FIDO2 security key over CTAP2 (05 §2.1, SK-8). Like legacy.go they belong to a foreign
// protocol: Symbolon's own formats never use them. The same functions serve the platform side (internal/ctap) and
// the software authenticator of the tests, so the known-answer vectors of spec/test-vectors/ctap.json pin both.

// PIN/UV auth protocol numbers (authenticatorGetInfo pinUvAuthProtocols).
const (
	CTAPProtocol1 = 1
	CTAPProtocol2 = 2
)

// CTAPCoordSize is the size of a P-256 coordinate of a COSE key agreement key (-2 x, -3 y).
const CTAPCoordSize = 32

// ErrCTAPProtocol reports a PIN/UV auth protocol number other than 1 and 2.
const ErrCTAPProtocol Error = "crypto: unsupported CTAP PIN/UV auth protocol"

const (
	prfSaltLabel = "WebAuthn PRF"
	ctapHMACInfo = "CTAP2 HMAC key"
	ctapAESInfo  = "CTAP2 AES key"
	// ctapTag1 is the length of a protocol-1 authenticate result (LEFT(HMAC, 16)).
	ctapTag1 = 16
	// ctapShared2 is the length of a protocol-2 shared secret (HMAC key ‖ AES key).
	ctapShared2 = 2 * KeySize
)

// PRFSalt returns the hmac-secret salt of a WebAuthn PRF input: SHA-256("WebAuthn PRF" ‖ 0x00 ‖ input) (WebAuthn
// level 3 §10.1.4, 02 PK-2), so that a CTAP2 client and a browser derive the same output from one credential.
func PRFSalt(input []byte) [HashSize]byte {
	return Hash([]byte(prfSaltLabel), []byte{0}, input)
}

// CTAPKey is an ephemeral P-256 key agreement key of a PIN/UV auth protocol (CTAP 2.1 §6.5.4). It prints as
// Redacted.
type CTAPKey struct{ k *ecdh.PrivateKey }

// GenerateCTAPKey returns a fresh key agreement key.
func GenerateCTAPKey() *CTAPKey {
	return &CTAPKey{must(ecdh.P256().GenerateKey(rand.Reader))}
}

// CTAPKeyFromScalar returns the key agreement key of a 32-byte big-endian P-256 scalar (test vectors and
// deterministic test authenticators). A scalar of another size, zero or not below the group order is ErrKeySize.
func CTAPKeyFromScalar(scalar []byte) (*CTAPKey, error) {
	k, err := ecdh.P256().NewPrivateKey(scalar)
	if err != nil {
		return nil, ErrKeySize
	}
	return &CTAPKey{k}, nil
}

// Public returns the affine coordinates x and y (32 bytes each) of the public key.
func (k *CTAPKey) Public() (x, y []byte) {
	b := k.k.PublicKey().Bytes() // uncompressed: 0x04 ‖ x ‖ y
	return b[1 : 1+CTAPCoordSize], b[1+CTAPCoordSize:]
}

// String returns Redacted.
func (*CTAPKey) String() string { return Redacted }

// GoString returns Redacted.
func (*CTAPKey) GoString() string { return Redacted }

// Format writes Redacted for every verb.
func (*CTAPKey) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(Redacted)) }

// Shared returns the shared secret of a PIN/UV auth protocol with the peer's public key (x, y): Z = the x-coordinate
// of ECDH on P-256, then SHA-256(Z) (protocol 1, 32 bytes) or HKDF-SHA-256(Z, 32 zero bytes, "CTAP2 HMAC key", 32) ‖
// HKDF-SHA-256(Z, 32 zero bytes, "CTAP2 AES key", 32) (protocol 2, 64 bytes). A point that is not on the curve is
// ErrPublicKey.
func (k *CTAPKey) Shared(protocol int, x, y []byte) (Secret, error) {
	if err := checkCTAPProtocol(protocol); err != nil {
		return nil, err
	}
	// x must have its size: otherwise a point split differently between x and y would still parse. A wrong y then
	// makes the encoding the wrong length, which NewPublicKey refuses.
	if len(x) != CTAPCoordSize {
		return nil, ErrPublicKey
	}
	pub, err := ecdh.P256().NewPublicKey(append(append([]byte{4}, x...), y...))
	if err != nil {
		return nil, ErrPublicKey
	}
	var shared Secret
	Erase(func() { shared = ctapShared(protocol, must(k.k.ECDH(pub))) }) // MH-1
	return shared, nil
}

// ctapShared derives the shared secret of a protocol from Z. A valid point never yields the point at infinity on a
// prime-order curve, so ECDH cannot fail for the checked point.
func ctapShared(protocol int, z []byte) Secret {
	if protocol == CTAPProtocol1 {
		h := sha256.Sum256(z)
		return clone(h[:])
	}
	salt := make([]byte, sha256.Size)
	out := make(Secret, 0, ctapShared2) // final size: no growth inside Erase (MH-3)
	out = append(out, hkdfKey(z, salt, []byte(ctapHMACInfo), KeySize)...)
	return append(out, hkdfKey(z, salt, []byte(ctapAESInfo), KeySize)...)
}

// CTAPEncrypt is encrypt(key, demPlaintext) of a PIN/UV auth protocol: AES-256-CBC without padding under the 32-byte
// shared secret and a zero IV (protocol 1), or under the AES half of the 64-byte shared secret with a random IV that
// is prepended (protocol 2). pt must be a non-empty multiple of 16 bytes.
func CTAPEncrypt(protocol int, key Secret, pt []byte) ([]byte, error) {
	return ctapEncrypt(protocol, key, pt, randomBytes(aesBlock))
}

// ctapEncrypt is CTAPEncrypt with the IV of protocol 2 given (protocol 1 ignores it).
func ctapEncrypt(protocol int, key Secret, pt, iv []byte) ([]byte, error) {
	aesKey, err := ctapAESKey(protocol, key)
	if err != nil {
		return nil, err
	}
	if len(pt) == 0 {
		return nil, ErrMalformed
	}
	if protocol == CTAPProtocol1 {
		return AESCBCEncrypt(aesKey, make([]byte, aesBlock), pt, false) //nolint:gosec // G407: protocol 1 fixes a zero IV (CTAP 2.1 §6.5.6); each key agreement gives a fresh key
	}
	ct, err := AESCBCEncrypt(aesKey, iv, pt, false)
	if err != nil {
		return nil, err
	}
	return append(append([]byte{}, iv...), ct...), nil
}

// CTAPDecrypt is decrypt(key, ciphertext) of a PIN/UV auth protocol (the inverse of CTAPEncrypt). CBC without a MAC
// cannot detect a wrong key; callers authenticate first (saltAuth, pinUvAuthParam) or check the result.
func CTAPDecrypt(protocol int, key Secret, ct []byte) (Secret, error) {
	aesKey, err := ctapAESKey(protocol, key)
	if err != nil {
		return nil, err
	}
	iv := make([]byte, aesBlock)
	if protocol == CTAPProtocol2 {
		if len(ct) < aesBlock {
			return nil, ErrMalformed
		}
		iv, ct = ct[:aesBlock], ct[aesBlock:]
	}
	if len(ct) == 0 {
		return nil, ErrMalformed
	}
	var pt []byte
	Erase(func() { pt, err = AESCBCDecrypt(aesKey, iv, ct, false) }) // MH-1: the hmac-secret output arrives here
	if err != nil {
		return nil, err
	}
	return Secret(pt), nil
}

// ctapAESKey returns the AES key of a shared secret: all of it (protocol 1; AES-256 refuses another size than 32
// bytes) or the last 32 of 64 bytes (protocol 2).
func ctapAESKey(protocol int, key Secret) ([]byte, error) {
	if err := checkCTAPProtocol(protocol); err != nil {
		return nil, err
	}
	if protocol == CTAPProtocol1 {
		return key, nil
	}
	if len(key) != ctapShared2 {
		return nil, ErrKeySize
	}
	return key[KeySize:], nil
}

// CTAPAuthenticate is authenticate(key, message) of a PIN/UV auth protocol: LEFT(HMAC-SHA-256(key, msg), 16) with a
// 16- or 32-byte key (protocol 1: the shared secret or a pinUvAuthToken), or HMAC-SHA-256 under the first 32 bytes of
// the key (protocol 2: the HMAC half of the shared secret, or a 32-byte pinUvAuthToken).
func CTAPAuthenticate(protocol int, key Secret, msg []byte) ([]byte, error) {
	if err := checkCTAPProtocol(protocol); err != nil {
		return nil, err
	}
	if protocol == CTAPProtocol1 {
		if err := checkToken1(key); err != nil {
			return nil, err
		}
		return ctapHMAC(key, msg)[:ctapTag1], nil
	}
	if len(key) < KeySize {
		return nil, ErrKeySize
	}
	return ctapHMAC(key[:KeySize], msg), nil
}

// checkToken1 accepts the key sizes of protocol 1: a 16- or 32-byte pinUvAuthToken or the 32-byte shared secret.
func checkToken1(key Secret) error {
	if len(key) == ctapTag1 {
		return nil
	}
	if len(key) == KeySize {
		return nil
	}
	return ErrKeySize
}

// CTAPVerify checks a tag of CTAPAuthenticate in constant time (ErrAuth on mismatch, also for a tag of the other
// protocol's length).
func CTAPVerify(protocol int, key Secret, msg, tag []byte) error {
	want, err := CTAPAuthenticate(protocol, key, msg)
	if err != nil {
		return err
	}
	return EqualMAC(want, tag)
}

func ctapHMAC(key, msg []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return m.Sum(nil)
}

// CTAPHMACSecret is the authenticator side of hmac-secret (CTAP 2.1 §12.5): HMAC-SHA-256(credRandom, salt) for a
// 32-byte credential secret and a 32-byte salt. Platforms never call it; software authenticators of the tests do,
// so that the output of a test authenticator is the one the vectors pin.
func CTAPHMACSecret(credRandom Secret, salt []byte) (Secret, error) {
	if len(credRandom) != KeySize {
		return nil, ErrKeySize
	}
	if len(salt) != HashSize {
		return nil, ErrLength
	}
	return Secret(ctapHMAC(credRandom, salt)), nil
}

func checkCTAPProtocol(protocol int) error {
	if protocol == CTAPProtocol1 {
		return nil
	}
	if protocol == CTAPProtocol2 {
		return nil
	}
	return ErrCTAPProtocol
}
