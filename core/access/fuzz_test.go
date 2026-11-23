package access

import (
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
)

// FuzzParseRequest: request wires from the server never panic and never pass with another version or out of range.
func FuzzParseRequest(f *testing.F) {
	r := &Request{V: Version, Mode: ModeRequest, Role: logs.RoleRead, Nonce: logs.ID{1}, Time: 1, Expiry: 2}
	f.Add(mustCBOR(wire{Request: mustCBOR(r), Sig: []byte{1}}))
	f.Add([]byte{0xa0})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := ParseRequest(b)
		if err != nil {
			return
		}
		if r.V != Version {
			t.Fatal("other version accepted")
		}
		if check(r) != nil {
			t.Fatal("out-of-range request accepted")
		}
	})
}
