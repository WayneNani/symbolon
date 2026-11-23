package crypto

import (
	"crypto/ecdh"
	"encoding/binary"
	"fmt"
)

// Pairing and sessions of the browser extension (spec 14 BX-10, BX-14): ephemeral X25519 keys, a commitment, the
// transcript th with the two typed codes, the pairing key and the CAEAD-GCM boxes of a session. Every byte string
// has a fixed length except the caller, which carries a len16 prefix (the extension has no CBOR encoder).

// Sizes of the browser-extension constructions.
const (
	// ExtKeySize is the size of an X25519 public key or private scalar.
	ExtKeySize = 32
	// ExtNonceSize is the size of a pairing or session nonce.
	ExtNonceSize = 32
	// ExtIDSize is the size of a pairing id.
	ExtIDSize = 16
	// MaxExtCaller is the longest caller string (14 BX-3 allows far less).
	MaxExtCaller = 255
	// ExtCodeE and ExtCodeA are the lengths of the two pairing codes in decimal digits.
	ExtCodeE = 8
	ExtCodeA = 6
)

// Labels of the browser extension (01 §13).
const (
	labelExtCommit   = "ext-pair-commit"
	labelExtPair     = "ext-pair"
	labelExtSAS      = "ext-pair-sas"
	labelExtPairKey  = "ext-pair-key"
	labelExtConfirm  = "ext-pair-confirm"
	labelExtSession  = "ext-session"
	labelExtRequest  = "ext-request"
	labelExtResponse = "ext-response"
)

// ExtDirection selects the key and label of a session box.
type ExtDirection int

// The two directions of a session.
const (
	// ExtRequest is a box from the extension to the app (label "ext-request", key k_e2a).
	ExtRequest ExtDirection = iota
	// ExtResponse is a box from the app to the extension (label "ext-response", key k_a2e).
	ExtResponse
)

// ExtKey is an ephemeral X25519 key of one pairing. It is never printed.
type ExtKey struct{ priv *ecdh.PrivateKey }

// GenerateExtKey returns a fresh ephemeral key.
func GenerateExtKey() *ExtKey {
	return &ExtKey{priv: must(ecdh.X25519().NewPrivateKey(randomBytes(ExtKeySize)))}
}

// ExtKeyFromSeed returns the key with the given 32-byte scalar (test vectors).
func ExtKeyFromSeed(seed Secret) (*ExtKey, error) {
	if len(seed) != ExtKeySize {
		return nil, ErrKeySize
	}
	return &ExtKey{priv: must(ecdh.X25519().NewPrivateKey(seed))}, nil
}

// Public returns the 32-byte public key.
func (k *ExtKey) Public() []byte { return k.priv.PublicKey().Bytes() }

// Shared returns X25519(k, peer). A peer key of the wrong size or of small order is ErrPublicKey.
func (k *ExtKey) Shared(peer []byte) (Secret, error) {
	if len(peer) != ExtKeySize {
		return nil, ErrPublicKey
	}
	pk := must(ecdh.X25519().NewPublicKey(peer))
	s, err := k.priv.ECDH(pk)
	if err != nil {
		return nil, ErrPublicKey // the all-zero output of a small-order point
	}
	return s, nil
}

// String returns Redacted.
func (ExtKey) String() string { return Redacted }

// GoString returns Redacted.
func (ExtKey) GoString() string { return Redacted }

// Format writes Redacted for every verb.
func (ExtKey) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(Redacted)) }

// ExtCommit returns H(LABEL("ext-pair-commit") ‖ pub ‖ nonce) (BX-10).
func ExtCommit(pub, nonce []byte) ([]byte, error) {
	if err := extSize(pub, ExtKeySize); err != nil {
		return nil, err
	}
	if err := extSize(nonce, ExtNonceSize); err != nil {
		return nil, err
	}
	h := Hash(Label(labelExtCommit), pub, nonce)
	return h[:], nil
}

// ExtTranscript returns th = H(LABEL("ext-pair") ‖ len16(caller) ‖ caller ‖ commit ‖ aPub ‖ aNonce ‖ ePub ‖ eNonce)
// (BX-10).
func ExtTranscript(caller string, commit, aPub, aNonce, ePub, eNonce []byte) ([]byte, error) {
	if err := extCaller(caller); err != nil {
		return nil, err
	}
	for _, p := range []struct {
		b []byte
		n int
	}{{commit, HashSize}, {aPub, ExtKeySize}, {aNonce, ExtNonceSize}, {ePub, ExtKeySize}, {eNonce, ExtNonceSize}} {
		if err := extSize(p.b, p.n); err != nil {
			return nil, err
		}
	}
	h := Hash(appendLen16(Label(labelExtPair), caller), commit, aPub, aNonce, ePub, eNonce)
	return h[:], nil
}

// ExtCodes returns the two pairing codes of a transcript (BX-10): code_e (8 digits, shown by the extension, typed
// into the app) and code_a (6 digits, shown by the app, typed into the extension).
func ExtCodes(th []byte) (codeE, codeA string, err error) {
	if err := extSize(th, HashSize); err != nil {
		return "", "", err
	}
	s := hkdfKey(th, nil, Label(labelExtSAS), 16)
	e := binary.BigEndian.Uint64(s[:8]) % 100_000_000
	a := binary.BigEndian.Uint64(s[8:]) % 1_000_000
	return fmt.Sprintf("%08d", e), fmt.Sprintf("%06d", a), nil
}

// EqualCode compares a typed code with the expected one in constant time (BX-11, BX-12).
func EqualCode(typed, want string) bool {
	return EqualMAC([]byte(typed), []byte(want)) == nil
}

// ExtPairKey returns K_pair = HKDF(shared, th, LABEL("ext-pair-key"), 32) (BX-10).
func ExtPairKey(shared Secret, th []byte) (Secret, error) {
	if err := extSize(shared, KeySize); err != nil {
		return nil, err
	}
	if err := extSize(th, HashSize); err != nil {
		return nil, err
	}
	return hkdfKey(shared, th, Label(labelExtPairKey), KeySize), nil
}

// ExtPairConfirm returns MAC(K_pair, "ext-pair-confirm", id ‖ th) (BX-10).
func ExtPairConfirm(key Secret, id, th []byte) ([]byte, error) {
	msg, err := extConfirmMsg(id, th)
	if err != nil {
		return nil, err
	}
	return MAC(key, labelExtConfirm, msg)
}

// VerifyExtPairConfirm checks a pair-done MAC in constant time (BX-12); a wrong tag is ErrAuth.
func VerifyExtPairConfirm(key Secret, id, th, tag []byte) error {
	msg, err := extConfirmMsg(id, th)
	if err != nil {
		return err
	}
	return VerifyMAC(key, labelExtConfirm, msg, tag)
}

func extConfirmMsg(id, th []byte) ([]byte, error) {
	if err := extSize(id, ExtIDSize); err != nil {
		return nil, err
	}
	if err := extSize(th, HashSize); err != nil {
		return nil, err
	}
	return append(append([]byte{}, id...), th...), nil
}

// ExtSessionKeys returns k_e2a ‖ k_a2e = HKDF(K_pair, eNonce ‖ aNonce, LABEL("ext-session") ‖ id ‖ len16(caller) ‖
// caller, 64) (BX-14).
func ExtSessionKeys(key Secret, id []byte, caller string, eNonce, aNonce []byte) (e2a, a2e Secret, err error) {
	if err := extSize(key, KeySize); err != nil {
		return nil, nil, err
	}
	if err := extSize(id, ExtIDSize); err != nil {
		return nil, nil, err
	}
	if err := extCaller(caller); err != nil {
		return nil, nil, err
	}
	if err := extSize(eNonce, ExtNonceSize); err != nil {
		return nil, nil, err
	}
	if err := extSize(aNonce, ExtNonceSize); err != nil {
		return nil, nil, err
	}
	salt := append(append([]byte{}, eNonce...), aNonce...)
	info := appendLen16(append(Label(labelExtSession), id...), caller)
	okm := hkdfKey(key, salt, info, 2*KeySize)
	return okm[:KeySize], okm[KeySize:], nil
}

// ExtSeal returns the box of a request or answer with counter c: CAEAD-GCM(key, label of dir, id ‖ u64be(c), pt)
// (BX-14).
func ExtSeal(key Secret, dir ExtDirection, id []byte, c uint64, pt []byte) ([]byte, error) {
	label, ad, err := extBox(dir, id, c)
	if err != nil {
		return nil, err
	}
	return CAEADGCMSeal(key, label, ad, pt)
}

// ExtOpen opens a box of ExtSeal; every failure that depends on the box, the key, the direction, the id or the
// counter is ErrAuth.
func ExtOpen(key Secret, dir ExtDirection, id []byte, c uint64, box []byte) (Secret, error) {
	label, ad, err := extBox(dir, id, c)
	if err != nil {
		return nil, err
	}
	return CAEADGCMOpen(key, label, ad, box)
}

func extBox(dir ExtDirection, id []byte, c uint64) (string, []byte, error) {
	if err := extSize(id, ExtIDSize); err != nil {
		return "", nil, err
	}
	label := labelExtRequest
	if dir != ExtRequest {
		label = labelExtResponse
	}
	return label, binary.BigEndian.AppendUint64(append([]byte{}, id...), c), nil
}

// extSize checks the length of a fixed-size input.
func extSize(b []byte, n int) error {
	if len(b) != n {
		return ErrMalformed
	}
	return nil
}

// extCaller checks a caller string: 1 to MaxExtCaller bytes (its form is checked by core/browserext, BX-3).
func extCaller(caller string) error {
	if caller == "" {
		return ErrMalformed
	}
	if len(caller) > MaxExtCaller {
		return ErrMalformed
	}
	return nil
}
