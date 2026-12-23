package auth_test

import (
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/server/internal/auth"
)

func TestOldBundle(t *testing.T) {
	b := crypto.GenerateAuthorityKeys().Bundle()
	var fields map[string]any
	if err := cbor.Unmarshal(b.Bytes(), &fields); err != nil {
		t.Fatal(err)
	}
	enc := func() []byte {
		out, err := cbor.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if auth.OldBundle(enc()) {
		t.Error("a bundle of today counts as old")
	}
	delete(fields, "g")
	if !auth.OldBundle(enc()) {
		t.Error("a bundle without a generation is not recognised")
	}
	delete(fields, "kem")
	for _, other := range [][]byte{enc(), {1, 2, 3}, nil} {
		if auth.OldBundle(other) {
			t.Errorf("%x counts as an old bundle", other)
		}
	}
}
