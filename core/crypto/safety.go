package crypto

import (
	"bytes"
	"fmt"
	"strings"
)

// Safety number layout (A11): 12 groups of 5 decimal digits from 60 bytes of HKDF output.
const (
	safetyGroups     = 12
	safetyGroupBytes = 5
	safetyModulus    = 100000
)

// SafetyNumber returns the safety number of two accounts given their genesis identity kids (A11):
// HKDF(ikm = H(LABEL("safety-number") ‖ min(a, b) ‖ max(a, b)), salt = empty, info = LABEL("safety-number-digits"),
// L = 60), split into 12 big-endian uint40 values, each reduced mod 100000 and printed as 5 digits. Groups are
// separated by a single space. The result does not depend on the order of a and b.
func SafetyNumber(a, b Kid) string {
	lo, hi := a, b
	if bytes.Compare(a[:], b[:]) > 0 {
		lo, hi = b, a
	}
	ikm := Hash(Label(labelSafetyNumber), lo[:], hi[:])
	okm := hkdfKey(ikm[:], nil, Label(labelSafetyDigits), safetyGroups*safetyGroupBytes)
	groups := make([]string, safetyGroups)
	for g := range safetyGroups {
		var v uint64
		for _, c := range okm[g*safetyGroupBytes : (g+1)*safetyGroupBytes] {
			v = v<<8 | uint64(c)
		}
		groups[g] = fmt.Sprintf("%05d", v%safetyModulus)
	}
	return strings.Join(groups, " ")
}
