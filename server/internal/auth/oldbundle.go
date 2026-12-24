package auth

import "github.com/WayneNani/symbolon/core/cbor"

// OldBundle reports whether a stored key bundle is of version 0.1, before bundles named their generation (spec/01 GN-1).
// Nothing reads such a key any more (spec/28 CM-5).
func OldBundle(stored []byte) bool {
	var old struct {
		SigEd []byte `cbor:"sig_ed"`
		SigML []byte `cbor:"sig_ml"`
		KEM   []byte `cbor:"kem"`
	}
	return cbor.Unmarshal(stored, &old) == nil
}
