package crypto

import (
	"crypto/aes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/salsa20"
)

// KeePass KDBX (spec/11 IE-17): the key schedule of KDBX 3.1 and 4.x, the AES-KDF, the HMAC block stream of KDBX 4,
// the payload ciphers and the inner random streams that protect values inside the XML. The file format itself is
// parsed by core/importer; only the cryptography lives here (depguard).

// KDBX cipher identifiers (the CipherID header field).
var (
	KDBXCipherAES256   = [16]byte{0x31, 0xc1, 0xf2, 0xe6, 0xbf, 0x71, 0x43, 0x50, 0xbe, 0x58, 0x05, 0x21, 0x6a, 0xfc, 0x5a, 0xff}
	KDBXCipherChaCha20 = [16]byte{0xd6, 0x03, 0x8a, 0x2b, 0x8b, 0x6f, 0x4c, 0xb5, 0xa5, 0x24, 0x33, 0x9a, 0x31, 0xdb, 0xb5, 0x9a}
)

// KDBX inner random stream identifiers.
const (
	KDBXStreamSalsa20  = 2
	KDBXStreamChaCha20 = 3
)

// MaxAESKDFRounds is the hard limit of AES-KDF rounds (IE-7).
const MaxAESKDFRounds = 1_000_000_000

// kdbxHeaderIndex is the block index whose HMAC key authenticates the KDBX 4 header.
const kdbxHeaderIndex = ^uint64(0)

// kdbxSalsaNonce is the fixed nonce of the Salsa20 inner stream.
var kdbxSalsaNonce = [8]byte{0xe8, 0x30, 0x09, 0x4b, 0x97, 0x20, 0x5d, 0x2a}

// KDBXCompositeKey returns the composite key SHA-256(SHA-256(password) ‖ keyFile): the password part is present
// if usePassword, the key-file part (32 bytes, see KDBXKeyFileKey) if keyFile is not nil.
func KDBXCompositeKey(password []byte, usePassword bool, keyFile Secret) Secret {
	h := sha256.New()
	if usePassword {
		pw := sha256.Sum256(password)
		h.Write(pw[:])
	}
	h.Write(keyFile)
	return Secret(h.Sum(nil))
}

// KDBXKeyFileKey returns the 32-byte key of a key file that is not an XML key file: 32 raw bytes are the key, 64
// hexadecimal digits are decoded, anything else is hashed with SHA-256. hexKey is the decoded form of a 64-digit
// file (nil otherwise); the caller decodes it, because the rules about what counts as hex belong to the parser.
func KDBXKeyFileKey(file, hexKey []byte) Secret {
	if len(hexKey) == KeySize {
		return clone(hexKey)
	}
	if len(file) == KeySize {
		return clone(file)
	}
	sum := sha256.Sum256(file)
	return clone(sum[:])
}

// KDBXAESKDF is the AES-KDF of KeePass: the two halves of the 32-byte composite key are each encrypted rounds times
// with AES-256-ECB under seed, and the result is hashed with SHA-256. seed is 32 bytes.
func KDBXAESKDF(key Secret, seed []byte, rounds uint64) (Secret, error) {
	if len(key) != KeySize {
		return nil, ErrKeySize
	}
	if len(seed) != KeySize {
		return nil, ErrKeySize
	}
	if rounds > MaxAESKDFRounds {
		return nil, ErrKDFLimit
	}
	b := must(aes.NewCipher(seed))
	var x [KeySize]byte
	copy(x[:], key)
	for range rounds {
		b.Encrypt(x[:16], x[:16])
		b.Encrypt(x[16:], x[16:])
	}
	sum := sha256.Sum256(x[:])
	clear(x[:])
	return clone(sum[:]), nil
}

// KDBXKeys returns the payload cipher key SHA-256(masterSeed ‖ transformed) and the HMAC base key
// SHA-512(masterSeed ‖ transformed ‖ 0x01) (the latter only used by KDBX 4).
func KDBXKeys(masterSeed []byte, transformed Secret) (cipherKey, hmacBase Secret, err error) {
	if len(masterSeed) != KeySize {
		return nil, nil, ErrKeySize
	}
	c := sha256.New()
	c.Write(masterSeed)
	c.Write(transformed)
	m := sha512.New()
	m.Write(masterSeed)
	m.Write(transformed)
	m.Write([]byte{1})
	return Secret(c.Sum(nil)), Secret(m.Sum(nil)), nil
}

// kdbxBlockKey is SHA-512(u64le(index) ‖ hmacBase).
func kdbxBlockKey(hmacBase Secret, index uint64) []byte {
	h := sha512.New()
	h.Write(binary.LittleEndian.AppendUint64(nil, index))
	h.Write(hmacBase)
	return h.Sum(nil)
}

// KDBXHeaderMAC returns the HMAC-SHA-256 of a KDBX 4 header.
func KDBXHeaderMAC(hmacBase Secret, header []byte) []byte {
	m := hmac.New(sha256.New, kdbxBlockKey(hmacBase, kdbxHeaderIndex))
	m.Write(header)
	return m.Sum(nil)
}

// KDBXBlockMAC returns the HMAC-SHA-256 of block index of the KDBX 4 block stream:
// HMAC(blockKey(index), u64le(index) ‖ i32le(len(data)) ‖ data).
func KDBXBlockMAC(hmacBase Secret, index uint64, data []byte) []byte {
	m := hmac.New(sha256.New, kdbxBlockKey(hmacBase, index))
	m.Write(binary.LittleEndian.AppendUint64(nil, index))
	m.Write(binary.LittleEndian.AppendUint32(nil, uint32(len(data)))) //nolint:gosec // G115: the caller bounds blocks
	m.Write(data)
	return m.Sum(nil)
}

// EqualMAC compares two MACs (or hashes) in constant time; a mismatch is ErrAuth.
func EqualMAC(got, want []byte) error {
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return ErrAuth
	}
	return nil
}

// KDBXDecrypt decrypts a KDBX payload: AES-256-CBC with PKCS#7 padding (16-byte iv) or ChaCha20 (12-byte iv).
// Unknown ciphers (Twofish) are ErrKDFParams.
func KDBXDecrypt(cipherID [16]byte, key Secret, iv, ct []byte) ([]byte, error) {
	return kdbxCrypt(cipherID, key, iv, ct, true)
}

// KDBXEncrypt is the inverse of KDBXDecrypt (used to write test databases).
func KDBXEncrypt(cipherID [16]byte, key Secret, iv, pt []byte) ([]byte, error) {
	return kdbxCrypt(cipherID, key, iv, pt, false)
}

func kdbxCrypt(cipherID [16]byte, key Secret, iv, data []byte, decrypt bool) ([]byte, error) {
	switch cipherID {
	case KDBXCipherAES256:
		if decrypt {
			return AESCBCDecrypt(key, iv, data, true)
		}
		return AESCBCEncrypt(key, iv, data, true)
	case KDBXCipherChaCha20:
		s, err := newChaChaStream(key, iv)
		if err != nil {
			return nil, err
		}
		return s.XOR(data), nil
	}
	return nil, ErrKDFParams
}

// KeyStream is a stateful stream cipher keystream: XOR continues where the previous call stopped. It is used for
// the inner random stream of KDBX, which protects values in document order.
type KeyStream struct {
	chacha *chacha20.Cipher
	salsa  *salsaStream
}

// XOR returns data XORed with the next len(data) bytes of the keystream.
func (k *KeyStream) XOR(data []byte) []byte {
	out := make([]byte, len(data))
	if k.chacha != nil {
		k.chacha.XORKeyStream(out, data)
		return out
	}
	k.salsa.xor(out, data)
	return out
}

// NewKDBXInnerStream returns the inner random stream of a KDBX file: Salsa20 with key SHA-256(key) and the fixed
// nonce, or ChaCha20 with key and nonce from SHA-512(key). Other identifiers (ARC4, none) are ErrKDFParams.
func NewKDBXInnerStream(id uint32, key []byte) (*KeyStream, error) {
	switch id {
	case KDBXStreamSalsa20:
		k := sha256.Sum256(key)
		return &KeyStream{salsa: &salsaStream{key: k, nonce: kdbxSalsaNonce}}, nil
	case KDBXStreamChaCha20:
		h := sha512.Sum512(key)
		return newChaChaStream(h[:32], h[32:44])
	}
	return nil, ErrKDFParams
}

func newChaChaStream(key, nonce []byte) (*KeyStream, error) {
	if len(key) != KeySize {
		return nil, ErrKeySize
	}
	c, err := chacha20.NewUnauthenticatedCipher(key, nonce)
	if err != nil {
		return nil, ErrMalformed // a nonce of the wrong size
	}
	return &KeyStream{chacha: c}, nil
}

// salsaStream is the Salsa20 keystream from its start: golang.org/x/crypto/salsa20 has no stateful API, so the
// keystream is generated from counter 0 into a buffer that doubles when more is needed (linear overall).
type salsaStream struct {
	key   [32]byte
	nonce [8]byte
	buf   []byte
	used  int
}

func (s *salsaStream) xor(out, in []byte) {
	need := s.used + len(in)
	if need > len(s.buf) {
		size := max(2*len(s.buf), need, 64)
		s.buf = make([]byte, size)
		salsa20.XORKeyStream(s.buf, s.buf, s.nonce[:], &s.key)
	}
	for i := range in {
		out[i] = in[i] ^ s.buf[s.used+i]
	}
	s.used = need
}
