package crypto

import (
	"crypto/sha1" //nolint:gosec // G505: SHA-1 is what the Pwned Passwords range API indexes by (spec 10 HE-15); never used for integrity
	"encoding/hex"
	"strings"
)

// PwnedDigestSize is the length of a PwnedDigest in hex digits.
const PwnedDigestSize = 2 * sha1.Size

// PwnedDigest returns SHA-1(password) as 40 upper-case hex digits, the index of the Have I Been Pwned "Pwned
// Passwords" range API (spec 10 HE-15). It is used only for that k-anonymous lookup: the client sends the first
// five digits and compares the rest locally. SHA-1 is required by the service; it is not used for anything else.
func PwnedDigest(password []byte) string {
	sum := sha1.Sum(password) //nolint:gosec // G401: see the import
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}
