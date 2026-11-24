package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
)

// WebPush message encryption (RFC 8291) with the content coding aes128gcm (RFC 8188), as UnifiedPush and WebPush
// push services expect it. The server seals the constant ping of spec 17 NT-4 to a subscription; the apps open it
// (NT-12). One record, no padding.
const (
	// WebPushPublicKeySize is the size of an uncompressed P-256 point (0x04 ‖ X ‖ Y): the subscription key p256dh
	// and the sender's ephemeral key in the header.
	WebPushPublicKeySize = 65
	// WebPushPrivateKeySize is the size of a P-256 private scalar.
	WebPushPrivateKeySize = 32
	// WebPushAuthSize is the size of the subscription's authentication secret.
	WebPushAuthSize = 16
	// WebPushRecordSize is the record size rs of every message this package seals.
	WebPushRecordSize = 4096
	// WebPushHeaderSize is the size of the aes128gcm header: salt(16) ‖ rs(4) ‖ idlen(1) ‖ keyid(65).
	WebPushHeaderSize = webPushSaltSize + 4 + 1 + WebPushPublicKeySize
	// WebPushMaxBody is the largest message UnifiedPush delivers (AND_3: 4096 bytes).
	WebPushMaxBody = 4096
	// WebPushMaxPlaintext is the largest plaintext that fits one record of a message of at most WebPushMaxBody.
	WebPushMaxPlaintext = WebPushMaxBody - WebPushHeaderSize - 1 - GCMTagSize

	webPushSaltSize  = 16
	webPushKeySize   = 16 // AES-128
	webPushDelimiter = 0x02
)

// HKDF infos of RFC 8291 §3.3, §3.4 and RFC 8188 §2.2, §2.3.
var (
	webPushKeyInfo   = []byte("WebPush: info\x00")
	webPushCEKInfo   = []byte("Content-Encoding: aes128gcm\x00")
	webPushNonceInfo = []byte("Content-Encoding: nonce\x00")
)

// WebPushCheckKeys validates the keys of a subscription: p256dh must be an uncompressed point on P-256 (not the
// point at infinity), auth exactly WebPushAuthSize bytes.
func WebPushCheckKeys(p256dh, auth []byte) error {
	if len(auth) != WebPushAuthSize {
		return ErrKeySize
	}
	_, err := webPushPublic(p256dh)
	return err
}

// WebPushSeal encrypts pt for the subscription (p256dh, auth) with a fresh ephemeral key and salt and returns the
// message body: header ‖ one record. pt is at most WebPushMaxPlaintext bytes.
func WebPushSeal(p256dh, auth, pt []byte) ([]byte, error) {
	if len(auth) != WebPushAuthSize {
		return nil, ErrKeySize
	}
	ua, err := webPushPublic(p256dh)
	if err != nil {
		return nil, err
	}
	if len(pt) > WebPushMaxPlaintext {
		return nil, ErrTooLarge
	}
	as := must(ecdh.P256().GenerateKey(rand.Reader))
	return webPushSeal(as, randomBytes(webPushSaltSize), ua, auth, pt), nil
}

// webPushSeal is WebPushSeal with the sender key and salt given (test vectors).
func webPushSeal(as *ecdh.PrivateKey, salt []byte, ua *ecdh.PublicKey, auth, pt []byte) []byte {
	asPub := as.PublicKey().Bytes()
	secret := must(as.ECDH(ua))
	aead, nonce := webPushKeys(secret, auth, ua.Bytes(), asPub, salt)
	body := make([]byte, 0, WebPushHeaderSize+len(pt)+1+GCMTagSize)
	body = append(body, salt...)
	body = binary.BigEndian.AppendUint32(body, WebPushRecordSize)
	body = append(body, WebPushPublicKeySize)
	body = append(body, asPub...)
	record := append(append(make([]byte, 0, len(pt)+1), pt...), webPushDelimiter)
	return aead.Seal(body, nonce, record, nil)
}

// WebPushOpen decrypts a message body for the subscription with private key uaPriv and secret auth. A body that
// does not follow the aes128gcm header format (single record, keyid of 65 bytes) is ErrMalformed; a body larger
// than WebPushMaxBody is ErrTooLarge; a sender key that is not a P-256 point is ErrPublicKey; a failed decryption or
// a padding delimiter other than 0x02 is ErrAuth.
func WebPushOpen(uaPriv, auth, body []byte) ([]byte, error) {
	if len(auth) != WebPushAuthSize {
		return nil, ErrKeySize
	}
	ua, err := ecdh.P256().NewPrivateKey(uaPriv) // also rejects any length but WebPushPrivateKeySize
	if err != nil {
		return nil, ErrKeySize
	}
	if len(body) > WebPushMaxBody {
		return nil, ErrTooLarge
	}
	if len(body) < WebPushHeaderSize+1+GCMTagSize {
		return nil, ErrMalformed
	}
	salt := body[:webPushSaltSize]
	rs := binary.BigEndian.Uint32(body[webPushSaltSize:])
	if body[webPushSaltSize+4] != WebPushPublicKeySize {
		return nil, ErrMalformed
	}
	record := body[WebPushHeaderSize:]
	// One record only: the record (with its tag) must fit rs. An rs below 18 (RFC 8188) leaves no room for a
	// delimiter and a tag, so such a message fails here or at the delimiter.
	if uint64(len(record)) > uint64(rs) {
		return nil, ErrMalformed
	}
	as, err := webPushPublic(body[webPushSaltSize+5 : WebPushHeaderSize])
	if err != nil {
		return nil, err
	}
	secret := must(ua.ECDH(as)) // P-256 has prime order: a valid point times a valid scalar is never the identity
	aead, nonce := webPushKeys(secret, auth, ua.PublicKey().Bytes(), as.Bytes(), salt)
	pt, err := aead.Open(nil, nonce, record, nil)
	if err != nil {
		return nil, ErrAuth
	}
	return webPushUnpad(pt)
}

// webPushUnpad strips the padding of the last record: trailing zeros, then the delimiter 0x02 (RFC 8188 §2,
// RFC 8291 §4: any other delimiter discards the message).
func webPushUnpad(pt []byte) ([]byte, error) {
	pt = bytes.TrimRight(pt, "\x00")
	if !bytes.HasSuffix(pt, []byte{webPushDelimiter}) {
		return nil, ErrAuth
	}
	return pt[:len(pt)-1], nil
}

// webPushPublic parses an uncompressed P-256 point.
func webPushPublic(b []byte) (*ecdh.PublicKey, error) {
	pk, err := ecdh.P256().NewPublicKey(b) // only the 65-byte uncompressed form, on the curve, not infinity
	if err != nil {
		return nil, ErrPublicKey
	}
	return pk, nil
}

// webPushKeys derives the AES-128-GCM key and nonce of RFC 8291 §3.3, §3.4: IKM from the ECDH secret and auth, then
// CEK and NONCE from IKM and the salt.
func webPushKeys(secret, auth, uaPub, asPub, salt []byte) (cipher.AEAD, []byte) {
	info := make([]byte, 0, len(webPushKeyInfo)+2*WebPushPublicKeySize)
	info = append(append(append(info, webPushKeyInfo...), uaPub...), asPub...)
	ikm := hkdfKey(secret, auth, info, HashSize)
	cek := hkdfKey(ikm, salt, webPushCEKInfo, webPushKeySize)
	nonce := hkdfKey(ikm, salt, webPushNonceInfo, GCMNonceSize)
	block := must(aes.NewCipher(cek))
	return must(cipher.NewGCM(block)), nonce
}
