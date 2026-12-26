// Package linkkey is what share links (core/sharelink, spec/08 §2-§3) and request links (core/requestlink, spec/18
// §3-§4) have in common: the secret in the URL fragment, the key schedule with the optional password, the server's
// verifier and the padding of what the links carry. The two differ in their Kind, which starts every label.
package linkkey

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/mailconfirm"
	"github.com/WayneNani/symbolon/core/text"
)

// Format constants of v1. None of them is ever read from the server (SL-2).
const (
	IDSize       = 16
	KeySize      = 32
	ModePlain    = 0x01
	ModePassword = 0x02
	// ModeEmail and ModeEmailPassword add the email confirmation of spec 18 §10 (MC-1).
	ModeEmail         = 0x03
	ModeEmailPassword = 0x04
	// Iterations is the PBKDF2-HMAC-SHA-256 iteration count of the password (08 §3, 18 §4).
	Iterations = 600_000
	// MaxPassword is the longest password in bytes after NFC normalisation.
	MaxPassword = 1024
	// PadBlock is the length granularity of padded encodings.
	PadBlock = 256
)

const baseSize = 1 + IDSize + KeySize

// Base is the part of the link secret that both kinds have (SL-5, RL-5): the id, the link key, whether a password is
// needed and whether the recipient confirms an email address (MC-1).
type Base struct {
	ID       [IDSize]byte
	Key      crypto.Secret
	Password bool
	Email    bool
}

// New returns a base with a random id and key for a link with the password and the email address ("": without), and
// the normalised address (MC-3). An invalid address is mailconfirm.ErrAddress.
func New(password, email string) (Base, string, error) {
	b := Base{Key: make([]byte, KeySize), Password: password != "", Email: email != ""}
	_, _ = rand.Read(b.Key) // crypto/rand.Read never fails
	_, _ = rand.Read(b.ID[:])
	if !b.Email {
		return b, "", nil
	}
	address, err := mailconfirm.NormalizeAddress(email)
	return b, address, err
}

// mode returns the mode byte of the link.
func (b Base) mode() byte {
	m := byte(ModePlain)
	if b.Password {
		m = ModePassword
	}
	if b.Email {
		m += ModeEmail - ModePlain
	}
	return m
}

// Fragment returns the URL fragment base64url(mode ‖ id ‖ K_link ‖ rest) without padding.
func (b Base) Fragment(rest []byte) string {
	return base64.RawURLEncoding.EncodeToString(bytes.Join([][]byte{{b.mode()}, b.ID[:], b.Key, rest}, nil))
}

// Parse parses a URL fragment (without "#") with rest bytes after the link key: base64url characters without padding
// of exactly that length, and a known mode; ok is false otherwise.
func Parse(s string, rest int) (b Base, tail []byte, ok bool) {
	if len(s) != base64.RawURLEncoding.EncodedLen(baseSize+rest) {
		return Base{}, nil, false
	}
	// Every decode error (a character outside the alphabet, trailing bits set) leaves raw short; the decoder also
	// skips '\r' and '\n', so a fragment of the right length can decode short without an error (OI-175). The length is
	// the one check for both.
	raw, _ := base64.RawURLEncoding.Strict().DecodeString(s)
	if len(raw) != baseSize+rest {
		return Base{}, nil, false
	}
	switch raw[0] {
	case ModePlain:
	case ModePassword:
		b.Password = true
	case ModeEmail:
		b.Email = true
	case ModeEmailPassword:
		b.Password, b.Email = true, true
	default:
		return Base{}, nil, false
	}
	copy(b.ID[:], raw[1:])
	b.Key = raw[1+IDSize : baseSize : baseSize]
	return b, raw[baseSize:], true
}

// Kind starts the labels of a kind of link (spec 01 §13).
type Kind string

// The kinds of links.
const (
	Share   Kind = "share"
	Request Kind = "request"
)

func (k Kind) label(name string) []byte { return crypto.Label(string(k) + "-" + name) }

// Keys are the keys of a link (08 §3, 18 §4): the content key, the access secret A and the address key K_mail (MC-2).
type Keys struct {
	Enc    crypto.Secret
	Access []byte
	Mail   crypto.Secret
}

// Derive runs the key schedule (SL-6, SL-7; RL-6, RL-7). ok is false if the password does not fit the link: a password
// link needs a valid one, a link without password refuses one.
func (k Kind) Derive(b Base, password string) (keys Keys, ok bool) {
	ikm := bytes.Clone(b.Key)
	if b.Password {
		p, ok := k.PasswordKey(password, b.ID)
		if !ok {
			return Keys{}, false
		}
		ikm = append(ikm, p...)
	} else if password != "" {
		return Keys{}, false
	}
	okm := must(crypto.HKDF(ikm, b.ID[:], append(k.label("key"), b.mode()), 3*KeySize))
	return Keys{Enc: okm[:KeySize], Access: bytes.Clone(okm[KeySize : 2*KeySize]), Mail: okm[2*KeySize:]}, true
}

// PasswordKey is P = PBKDF2-HMAC-SHA-256(UTF-8(NFC(password)), LABEL(kind-password) ‖ id, 600 000, 32); ok is false
// for a password that is empty, longer than MaxPassword or not valid text.
func (k Kind) PasswordKey(password string, id [IDSize]byte) (key crypto.Secret, ok bool) {
	pw, err := text.NFC(password)
	if err != nil {
		return nil, false
	}
	if pw == "" {
		return nil, false
	}
	if len(pw) > MaxPassword {
		return nil, false
	}
	return must(crypto.PBKDF2([]byte(pw), append(k.label("password"), id[:]...), Iterations, KeySize)), true
}

// Verifier returns V = H(LABEL(kind-access) ‖ access), what the server stores and compares (SL-11, RL-12).
func (k Kind) Verifier(access []byte) [crypto.HashSize]byte {
	return crypto.Hash(k.label("access"), access)
}

// Pad returns the zero bytes with which an encoding of n bytes with an empty pad (one header byte) grows to a
// multiple of PadBlock: n - 1 + header(k) + k.
func Pad(n int) []byte {
	for k := 0; ; k++ {
		if (n-1+byteStringHeader(k)+k)%PadBlock == 0 {
			return make([]byte, k)
		}
	}
}

// byteStringHeader is the size of the CBOR header of a byte string of length k (k < 65536).
func byteStringHeader(k int) int {
	if k < 24 {
		return 1
	}
	if k < 256 {
		return 2
	}
	return 3
}

// IsPad reports whether every byte of a decoded pad is zero.
func IsPad(pad []byte) bool {
	for _, p := range pad {
		if p != 0 {
			return false
		}
	}
	return true
}

// invariantPanic is the panic value of must: a bug in this package, never bad input.
const invariantPanic = "linkkey: internal invariant violated"

// must unwraps results that can only fail on programming errors (HKDF and PBKDF2 with fixed lengths).
func must[T any](v T, err error) T {
	if err != nil {
		panic(invariantPanic)
	}
	return v
}
