package crypto

import (
	"crypto/subtle"
	"strings"
)

// Code format (A10): 130 random bits stored as 17 bytes big-endian with the top 6 bits zero, a 10-bit checksum,
// and the 140-bit value in Crockford Base32 as 7 groups of 4 characters.
const (
	// CodeSize is the size of a code's secret bits in bytes.
	CodeSize = 17
	// CodeTextLen is the number of Base32 characters of a code, without separators.
	CodeTextLen = 28
	// maxCodeInput bounds the raw input to ParseCode (28 characters plus generous separators).
	maxCodeInput = 64
	codeDataBits = 130
	codeLeadBits = 8*CodeSize - codeDataBits // 6 zero bits at the top of the 17 bytes
	codeBits     = codeDataBits + 10
	codeGroup    = 4
	codeTopMask  = 0xff &^ (0xff >> codeLeadBits) // mask of the leading zero bits in byte 0
)

// crockford is the Crockford Base32 alphabet.
const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// Decoding table markers (5-bit values are 0..31).
const (
	codeInvalid byte = 0xff
	codeSkip    byte = 0xfe
)

// codeDecode maps an input byte to its 5-bit value, codeSkip or codeInvalid.
var codeDecode = buildCodeDecode()

func buildCodeDecode() [256]byte {
	var t [256]byte
	for i := range t {
		t[i] = codeInvalid
	}
	var v byte
	for _, c := range []byte(crockford) {
		t[c] = v
		t[strings.ToLower(string(c))[0]] = v
		v++
	}
	t['O'], t['o'] = 0, 0
	t['I'], t['i'], t['L'], t['l'] = 1, 1, 1, 1
	t['-'], t[' '] = codeSkip, codeSkip
	return t
}

// GenerateCode returns a fresh random code (130 bits).
func GenerateCode() Secret {
	c := randomBytes(CodeSize)
	c[0] &^= codeTopMask
	return c
}

// FormatCode returns the text form of a code: 28 Crockford Base32 characters in 7 groups of 4 separated by '-'.
// The code must be 17 bytes with the top 6 bits zero.
func FormatCode(code Secret) (string, error) {
	if len(code) != CodeSize {
		return "", ErrKeySize
	}
	if code[0]&codeTopMask != 0 {
		return "", ErrKeySize
	}
	check := codeChecksum(code)
	var sb strings.Builder
	for j := range CodeTextLen {
		if j%codeGroup == 0 {
			if j > 0 {
				sb.WriteByte('-')
			}
		}
		v := 0
		for i := 5 * j; i < 5*j+5; i++ {
			v = v<<1 | codeBit(code, check, i)
		}
		sb.WriteByte(crockford[v])
	}
	return sb.String(), nil
}

// ParseCode parses the text form of a code. It is case-insensitive, maps O to 0 and I, L to 1, ignores '-' and
// spaces, and rejects every other character (ErrCodeFormat) and a wrong checksum (ErrCodeChecksum).
func ParseCode(s string) (Secret, error) {
	if len(s) > maxCodeInput {
		return nil, ErrCodeFormat
	}
	var vals [CodeTextLen]byte
	n := 0
	for i := range len(s) {
		v := codeDecode[s[i]]
		if v == codeSkip {
			continue
		}
		if v == codeInvalid {
			return nil, ErrCodeFormat
		}
		if n == CodeTextLen {
			return nil, ErrCodeFormat
		}
		vals[n] = v
		n++
	}
	if n != CodeTextLen {
		return nil, ErrCodeFormat
	}
	code := make(Secret, CodeSize)
	var check uint16
	for i := range codeBits {
		bit := vals[i/5] >> (4 - i%5) & 1
		if i < codeDataBits {
			pos := i + codeLeadBits
			code[pos/8] |= bit << (7 - pos%8)
			continue
		}
		check = check<<1 | uint16(bit)
	}
	if subtle.ConstantTimeEq(int32(check), int32(codeChecksum(code))) != 1 {
		return nil, ErrCodeChecksum
	}
	return code, nil
}

// codeChecksum returns the top 10 bits of H(LABEL("code-check") ‖ code).
func codeChecksum(code []byte) uint16 {
	h := Hash(Label(labelCodeCheck), code)
	return uint16(h[0])<<2 | uint16(h[1]>>6)
}

// codeBit returns bit i (0 = most significant) of the 140-bit value code[130 bits] ‖ check[10 bits].
func codeBit(code []byte, check uint16, i int) int {
	if i < codeDataBits {
		pos := i + codeLeadBits
		return int(code[pos/8]>>(7-pos%8)) & 1
	}
	return int(check>>(codeBits-1-i)) & 1
}
