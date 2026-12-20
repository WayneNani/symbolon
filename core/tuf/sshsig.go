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

// slhVerify verifies the SLH-DSA half (PQ-3); the namespace is the context. A variable so that the tests of this
// package can sign hundreds of files with a fast stand-in (a real signature takes a second); TestRealSLH checks
// the real one.
var slhVerify = crypto.VerifySLH

// verifySig checks one signature entry by k (PQ-3): the SSHSIG half always; for a hybrid key also the SLH half, in
// lowercase hex of exactly the signature size; for a classical key the entry must have no SLH half.
func verifySig(k pubKey, ns string, msg []byte, s Signature) bool {
	if !verifySSHSIG(k.ssh, ns, msg, s.Sig) {
		return false
	}
	if k.slh == nil {
		return s.SLH == ""
	}
	// Text that is not the lowercase hex of a signature gives nil, which verifies nothing.
	sig, _ := lowerHex(s.SLH, crypto.SLHSignatureSize)
	return slhVerify(k.slh, ns, msg, sig)
}

// verifyRole counts the distinct keys of role whose signature over msg verifies and requires the threshold. Each key
// counts once, however many entries name it.
func verifyRole(msg []byte, sigs []Signature, r Role, keys map[string]pubKey, ns string) error {
	valid := make(map[string]bool, len(r.KeyIDs))
	for _, s := range sigs {
		if verifySig(roleKey(r, keys, s.KeyID), ns, msg, s) {
			valid[s.KeyID] = true
		}
	}
	if len(valid) < r.Threshold {
		return ErrSignature
	}
	return nil
}

// roleKey returns the key of id if id belongs to the role, else the zero key (which verifies nothing).
func roleKey(r Role, keys map[string]pubKey, id string) pubKey {
	if !slices.Contains(r.KeyIDs, id) {
		return pubKey{}
	}
	return keys[id]
}
