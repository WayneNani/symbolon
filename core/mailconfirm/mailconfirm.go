package mailconfirm

import (
	"crypto/rand"
	"encoding/binary"
	"io"
	"strings"

	"github.com/WayneNani/symbolon/core/crypto"
)

// Error is the type of the sentinel errors of this package. Messages never contain addresses, codes or keys.
type Error string

// Error implements the error interface.
func (e Error) Error() string { return string(e) }

// Errors (see the package documentation).
const (
	ErrAddress Error = "mailconfirm: invalid email address"
	ErrKind    Error = "mailconfirm: unknown link kind"
	ErrSealed  Error = "mailconfirm: sealed address does not open"
	ErrCode    Error = "mailconfirm: invalid code"
)

// Format constants (spec 18 §10). None of them is ever read from the server.
const (
	// KindShare and KindRequest are the link kinds in the associated data of a sealed address (MC-4).
	KindShare   = 0x01
	KindRequest = 0x02
	// KeySize is the size of the address key K_mail (MC-2); IDSize the size of a link id.
	KeySize = 32
	IDSize  = 16
	// MinAddress and MaxAddress bound an address in bytes; MaxLocal and MaxLabel its local part and domain labels.
	// The domain limit of 253 bytes follows from MaxAddress.
	MinAddress = 6
	MaxAddress = 254
	MaxLocal   = 64
	MaxLabel   = 63
	// PlainSize is the padded plaintext of a sealed address, SealedSize the sealed address (MC-4).
	PlainSize  = 256
	SealedSize = PlainSize + crypto.GCMOverhead
	// CodeDigits is the length of a code (MC-5).
	CodeDigits = 6
)

// Labels (spec 01 §13).
const (
	labelSeal = "share-mail"
	labelCode = "mail-code"
)

// atext are the characters of an RFC 5322 dot-atom besides letters and digits.
const atext = "!#$%&'*+-/=?^_`{|}~"

// CheckAddress reports whether s is an address of MC-3: ASCII local@domain, 6…254 bytes, a dot-atom local part of
// at most 64 bytes, a domain of at least two LDH labels of at most 63 bytes whose last label is not all digits.
func CheckAddress(s string) error {
	if len(s) < MinAddress {
		return ErrAddress
	}
	if len(s) > MaxAddress {
		return ErrAddress
	}
	// Without an '@' the domain is empty, which checkDomain refuses (fewer than two labels).
	local, domain, _ := strings.Cut(s, "@")
	if err := checkLocal(local); err != nil {
		return err
	}
	return checkDomain(domain)
}

func checkLocal(l string) error {
	if l == "" {
		return ErrAddress
	}
	if len(l) > MaxLocal {
		return ErrAddress
	}
	if strings.HasPrefix(l, ".") {
		return ErrAddress
	}
	if strings.HasSuffix(l, ".") {
		return ErrAddress
	}
	if strings.Contains(l, "..") {
		return ErrAddress
	}
	for i := range len(l) {
		if !localChar(l[i]) {
			return ErrAddress
		}
	}
	return nil
}

func localChar(c byte) bool {
	if alnum(c) {
		return true
	}
	if c == '.' {
		return true
	}
	return strings.IndexByte(atext, c) >= 0
}

func alnum(c byte) bool {
	if c >= 'a' {
		return c <= 'z'
	}
	if c >= 'A' {
		return c <= 'Z'
	}
	return digit(c)
}

func digit(c byte) bool {
	if c < '0' {
		return false
	}
	return c <= '9'
}

func checkDomain(d string) error {
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return ErrAddress
	}
	for _, l := range labels {
		if err := checkLabel(l); err != nil {
			return err
		}
	}
	if allDigits(labels[len(labels)-1]) {
		return ErrAddress
	}
	return nil
}

func checkLabel(l string) error {
	if l == "" {
		return ErrAddress
	}
	if len(l) > MaxLabel {
		return ErrAddress
	}
	if strings.HasPrefix(l, "-") {
		return ErrAddress
	}
	if strings.HasSuffix(l, "-") {
		return ErrAddress
	}
	for i := range len(l) {
		if !ldh(l[i]) {
			return ErrAddress
		}
	}
	return nil
}

func ldh(c byte) bool {
	if c == '-' {
		return true
	}
	return alnum(c)
}

func allDigits(s string) bool {
	for i := range len(s) {
		if !digit(s[i]) {
			return false
		}
	}
	return true
}

// NormalizeAddress checks s (MC-3) and returns it with the domain in lower case, as the creating client seals it.
func NormalizeAddress(s string) (string, error) {
	if err := CheckAddress(s); err != nil {
		return "", err
	}
	at := strings.IndexByte(s, '@')
	return s[:at+1] + strings.ToLower(s[at+1:]), nil
}

// ad is the associated data kind ‖ id of a sealed address.
func ad(kind byte, id [IDSize]byte) ([]byte, error) {
	if kind != KindShare {
		if kind != KindRequest {
			return nil, ErrKind
		}
	}
	return append([]byte{kind}, id[:]...), nil
}

// Seal returns E = CAEAD-GCM.Seal(key, "share-mail", kind ‖ id, len ‖ address ‖ zeros) of SealedSize bytes (MC-4).
// address must pass CheckAddress; key is the link's K_mail.
func Seal(key crypto.Secret, kind byte, id [IDSize]byte, address string) ([]byte, error) {
	a, err := ad(kind, id)
	if err != nil {
		return nil, err
	}
	if err := CheckAddress(address); err != nil {
		return nil, err
	}
	pt := make([]byte, PlainSize)
	pt[0] = byte(len(address)) //nolint:gosec // G115: at most MaxAddress (CheckAddress)
	copy(pt[1:], address)
	sealed, err := crypto.CAEADGCMSeal(key, labelSeal, a, pt)
	if err != nil {
		return nil, ErrSealed
	}
	return sealed, nil
}

// Open reverses Seal (MC-4): exactly SealedSize bytes that open under key with the same kind and id, a length byte
// within the address limits, zero padding and an address that passes CheckAddress.
func Open(key crypto.Secret, kind byte, id [IDSize]byte, sealed []byte) (string, error) {
	a, err := ad(kind, id)
	if err != nil {
		return "", err
	}
	if len(sealed) != SealedSize {
		return "", ErrSealed
	}
	pt, err := crypto.CAEADGCMOpen(key, labelSeal, a, sealed)
	if err != nil {
		return "", ErrSealed
	}
	n := int(pt[0])
	if n < MinAddress {
		return "", ErrSealed
	}
	if n > MaxAddress {
		return "", ErrSealed
	}
	for _, b := range pt[1+n:] {
		if b != 0 {
			return "", ErrSealed
		}
	}
	address := string(pt[1 : 1+n])
	if err := CheckAddress(address); err != nil {
		return "", err
	}
	return address, nil
}

// codeSpace is 10^CodeDigits; codeLimit the largest multiple of it that fits in 32 bits (rejection sampling).
const (
	codeSpace = 1_000_000
	codeLimit = (1 << 32) / codeSpace * codeSpace
)

// NewCode returns a code of CodeDigits decimal digits, uniform, from crypto/rand (MC-5).
func NewCode() string { return newCode(rand.Reader) }

// newCode draws a code from r by rejection sampling over 32-bit values. r never fails for crypto/rand; a failing
// reader is a programming error.
func newCode(r io.Reader) string {
	var b [4]byte
	for {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			panic(invariantPanic)
		}
		v := binary.BigEndian.Uint32(b[:])
		if v < codeLimit {
			return formatCode(v % codeSpace)
		}
	}
}

// formatCode writes v (< codeSpace) with leading zeros.
func formatCode(v uint32) string {
	var out [CodeDigits]byte
	for i := CodeDigits - 1; i >= 0; i-- {
		out[i] = byte('0' + v%10)
		v /= 10
	}
	return string(out[:])
}

// CheckCode reports whether s is exactly CodeDigits ASCII digits.
func CheckCode(s string) error {
	if len(s) != CodeDigits {
		return ErrCode
	}
	for i := range len(s) {
		if !digit(s[i]) {
			return ErrCode
		}
	}
	return nil
}

// CodeHash is H(LABEL("mail-code") ‖ id ‖ code), the stored form of a code (MC-5). The server compares SHA-256 of
// both sides, so the comparison's timing reveals nothing usable.
func CodeHash(id [IDSize]byte, code string) [crypto.HashSize]byte {
	return crypto.Hash(crypto.Label(labelCode), id[:], []byte(code))
}

// invariantPanic is the panic value of a failing random source: a bug, never bad input.
const invariantPanic = "mailconfirm: internal invariant violated"
