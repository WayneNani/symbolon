package emergency

import (
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
)

// FuzzParseRequest: request wires from the server never panic and never pass with another version.
func FuzzParseRequest(f *testing.F) {
	r := &Request{V: Version, Nonce: logs.ID{1}}
	f.Add(mustCBOR(requestWire{Request: mustCBOR(r), Sig: []byte{1}}))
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
	})
}
