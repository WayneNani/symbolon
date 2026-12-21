package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/x509"
)

// Primitives of foreign formats (spec/11): AES-256-CBC (KDBX, Bitwarden, PuTTY), PBKDF2-SHA-256 and HKDF-Expand
// (Bitwarden), encrypt-then-MAC with HMAC-SHA-256 (Bitwarden EncString type 2), PKCS#8 keys (CXF, passkeys). They
// are used only to read and write files of other programs; Symbolon's own formats use the constructions of 01.

const (
	// MaxPBKDF2Iterations is the hard limit of PBKDF2 iterations from a file (IE-7).
	MaxPBKDF2Iterations = 10_000_000
	// MaxPasskeyKey bounds a passkey private key (PKCS#8), as the item schema does (04 IT-12).
	MaxPasskeyKey = 512
	aesBlock      = aes.BlockSize
)

// ErrPasskeyKey reports a passkey private key that is not a PKCS#8 P-256, P-384, P-521 or Ed25519 key.
const ErrPasskeyKey Error = "crypto: unsupported passkey private key" //nolint:gosec // G101: an error message

// AESCBCDecrypt decrypts AES-256-CBC. With unpad the PKCS#7 padding is checked and removed (a wrong key usually
// fails here: ErrAuth); without it the length must be a multiple of the block size.
func AESCBCDecrypt(key, iv, ct []byte, unpad bool) ([]byte, error) {
	b, err := cbcCheck(key, iv, ct)
	if err != nil {
		return nil, err
	}
	pt := make([]byte, len(ct))
	cipher.NewCBCDecrypter(b, iv).CryptBlocks(pt, ct)
	if !unpad {
		return pt, nil
	}
	return pkcs7Unpad(pt)
}

// AESCBCEncrypt encrypts AES-256-CBC, with PKCS#7 padding if pad (else len(pt) must be a multiple of 16).
func AESCBCEncrypt(key, iv, pt []byte, pad bool) ([]byte, error) {
	if pad {
		n := aesBlock - len(pt)%aesBlock
		pt = append(append([]byte{}, pt...), make([]byte, n)...)
		for i := len(pt) - n; i < len(pt); i++ {
			pt[i] = byte(n)
		}
	}
	b, err := cbcCheck(key, iv, pt)
	if err != nil {
		return nil, err
	}
	ct := make([]byte, len(pt))
	cipher.NewCBCEncrypter(b, iv).CryptBlocks(ct, pt)
	return ct, nil
}

// cbcCheck checks the sizes of key, iv and data and returns the block cipher.
func cbcCheck(key, iv, data []byte) (cipher.Block, error) {
	if len(key) != KeySize {
		return nil, ErrKeySize
	}
	if len(iv) != aesBlock {
		return nil, ErrMalformed
	}
	if len(data)%aesBlock != 0 {
		return nil, ErrMalformed
	}
	return must(aes.NewCipher(key)), nil
}

// pkcs7Unpad removes PKCS#7 padding (1…16 bytes, all equal to the count).
func pkcs7Unpad(pt []byte) ([]byte, error) {
	if len(pt) == 0 {
		return nil, ErrAuth
	}
	n := int(pt[len(pt)-1])
	if n == 0 {
		return nil, ErrAuth
	}
	if n > aesBlock {
		return nil, ErrAuth
	}
	for _, c := range pt[len(pt)-n:] {
		if int(c) != n {
			return nil, ErrAuth
		}
	}
	return pt[:len(pt)-n], nil
}

// PBKDF2SHA256 derives length bytes with PBKDF2-HMAC-SHA-256 (RFC 8018). iterations is bounded by
// MaxPBKDF2Iterations; length by 1…64.
func PBKDF2SHA256(password, salt []byte, iterations, length int) (Secret, error) {
	if iterations < 1 {
		return nil, ErrKDFParams
	}
	if iterations > MaxPBKDF2Iterations {
		return nil, ErrKDFLimit
	}
	if length < 1 {
		return nil, ErrLength
	}
	if length > 64 {
		return nil, ErrLength
	}
	return must(pbkdf2.Key(sha256.New, string(password), salt, iterations, length)), nil
}

// HKDFExpand is HKDF-Expand-SHA-256(prk, info, length) (RFC 5869 §2.3) without the extract step (Bitwarden key
// stretching). prk is at least 32 bytes; length 1…255·32.
func HKDFExpand(prk Secret, info []byte, length int) (Secret, error) {
	if len(prk) < KeySize {
		return nil, ErrKeySize
	}
	if length < 1 {
		return nil, ErrLength
	}
	if length > maxHKDF {
		return nil, ErrLength
	}
	var okm Secret
	Erase(func() { okm = must(hkdf.Expand(sha256.New, prk, string(info), length)) })
	return okm, nil
}

// EncThenMACOpen checks tag = HMAC-SHA-256(macKey, iv ‖ ct) in constant time and then decrypts AES-256-CBC with
// PKCS#7 padding (Bitwarden EncString type 2). Every failure after the size checks is ErrAuth.
func EncThenMACOpen(encKey, macKey Secret, iv, ct, tag []byte) ([]byte, error) {
	if len(macKey) != KeySize {
		return nil, ErrKeySize
	}
	if err := EqualMAC(encThenMAC(macKey, iv, ct), tag); err != nil {
		return nil, err
	}
	return AESCBCDecrypt(encKey, iv, ct, true)
}

// EncThenMACSeal encrypts pt with AES-256-CBC and PKCS#7 padding and returns ct and HMAC-SHA-256(macKey, iv ‖ ct).
func EncThenMACSeal(encKey, macKey Secret, iv, pt []byte) (ct, tag []byte, err error) {
	if len(macKey) != KeySize {
		return nil, nil, ErrKeySize
	}
	ct, err = AESCBCEncrypt(encKey, iv, pt, true)
	if err != nil {
		return nil, nil, err
	}
	return ct, encThenMAC(macKey, iv, ct), nil
}

func encThenMAC(macKey Secret, iv, ct []byte) []byte {
	m := hmac.New(sha256.New, macKey)
	m.Write(iv)
	m.Write(ct)
	return m.Sum(nil)
}

// CheckPasskeyKey accepts a PKCS#8 private key of a passkey: ECDSA on P-256, P-384 or P-521, or Ed25519, at most
// MaxPasskeyKey bytes (IE-9, IE-13).
func CheckPasskeyKey(der []byte) error {
	if len(der) > MaxPasskeyKey {
		return ErrPasskeyKey
	}
	k, _ := x509.ParsePKCS8PrivateKey(der) // nil on failure: the default case
	switch p := k.(type) {
	case *ecdsa.PrivateKey:
		if checkCurve(p.Curve) != nil {
			return ErrPasskeyKey
		}
		return nil
	case ed25519.PrivateKey:
		return nil
	}
	return ErrPasskeyKey
}

// ParseSSHPKCS8 parses an SSH private key in PKCS#8 DER (CXF ssh-key credentials) within the limits of SA-3.
func ParseSSHPKCS8(der []byte) (*SSHKey, error) {
	if len(der) > MaxSSHKeyData {
		return nil, ErrSSHKeyLimit
	}
	k, _ := x509.ParsePKCS8PrivateKey(der) // nil on failure, which newSSHKey refuses
	return newSSHKey(k, false)
}

// PKCS8 returns the key in PKCS#8 DER (CXF export).
func (k *SSHKey) PKCS8() []byte { return must(x509.MarshalPKCS8PrivateKey(k.priv)) }
