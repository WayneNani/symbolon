package tuf

import (
	"encoding/hex"
	"slices"

	"github.com/WayneNani/symbolon/core/crypto"
)

// verifySSHSIG checks a hex-encoded SSHSIG blob over msg by the key blob pub in the namespace ns (UP-4: the checks
// of crypto.VerifySSHSIG, FIDO2 user presence and verification included).
func verifySSHSIG(pub []byte, ns string, msg []byte, sigHex string) bool {
	blob, err := hex.DecodeString(sigHex)
	if err != nil {
		return false
	}
	return crypto.VerifySSHSIG(pub, ns, msg, blob) == nil
}

// verifyRole counts the distinct keys of role whose signature over msg verifies and requires the threshold.
func verifyRole(msg []byte, sigs []Signature, r Role, keys map[string][]byte, ns string) error {
	valid := make(map[string]bool, len(r.KeyIDs))
	for _, s := range sigs {
		if verifySSHSIG(roleKey(r, keys, s.KeyID), ns, msg, s.Sig) {
			valid[s.KeyID] = true
		}
	}
	if len(valid) < r.Threshold {
		return ErrSignature
	}
	return nil
}

// roleKey returns the key of id if id belongs to the role, else nil (which verifies nothing).
func roleKey(r Role, keys map[string][]byte, id string) []byte {
	if !slices.Contains(r.KeyIDs, id) {
		return nil
	}
	return keys[id]
}
