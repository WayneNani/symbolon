package crypto

import "strings"

// Fingerprint layout (A14, spec 01 §11): the first 140 bits of a 32-byte identifier in Crockford Base32,
// 28 symbols in 7 groups of 4, without checksum.
const fingerprintSymbols = 28

// Fingerprint returns the human-comparable fingerprint of a 32-byte identifier (machine kid, account genesis kid,
// org genesis hash): int(x[0:18]) >> 4 in Crockford Base32, shown as 7 groups of 4 joined by '-'.
func Fingerprint(x Kid) string {
	var sb strings.Builder
	for j := range fingerprintSymbols {
		if j%codeGroup == 0 {
			if j > 0 {
				sb.WriteByte('-')
			}
		}
		v := 0
		for i := 5 * j; i < 5*j+5; i++ {
			v = v<<1 | int(x[i/8]>>(7-i%8))&1
		}
		sb.WriteByte(crockford[v])
	}
	return sb.String()
}

// CheckPin compares the genesis kid presented for an account with the pinned one and returns ErrKeyChanged if they
// differ (spec 02, PN-3).
func CheckPin(pinned, presented Kid) error {
	if pinned != presented {
		return ErrKeyChanged
	}
	return nil
}
