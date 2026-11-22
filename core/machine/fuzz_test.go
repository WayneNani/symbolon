package machine

import (
	"bytes"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

// Fuzz targets for every decoder of untrusted or stored bytes (docs/engineering.md, testing standard 6). Each
// target checks that the decoder never panics and that whatever it accepts re-encodes to an input it accepts again.

func FuzzDecodeState(f *testing.F) {
	f.Add(validState().Encode())
	f.Add([]byte{0xa0})
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := DecodeState(b)
		if err != nil {
			return
		}
		if _, err := DecodeState(s.Encode()); err != nil {
			t.Fatalf("accepted state does not round-trip: %v", err)
		}
	})
}

func FuzzDecodeRequest(f *testing.F) {
	r := &Request{Machine: logs.ID{1}, Name: "web-01", Bundle: crypto.GenerateAuthorityKeys().Bundle()}
	f.Add(r.Encode())
	f.Add(RequestPrefix)
	f.Fuzz(func(t *testing.T, line string) {
		r, err := DecodeRequest(line)
		if err != nil {
			return
		}
		if _, err := DecodeRequest(r.Encode()); err != nil {
			t.Fatalf("accepted request does not round-trip: %v", err)
		}
	})
}

func FuzzDecodeGrant(f *testing.F) {
	g := &Grant{Name: "prod", Vault: logs.ID{2}, Entry: logs.Hash{3}, Envelope: []byte{4}}
	f.Add(g.Encode())
	f.Add(GrantPrefix)
	f.Fuzz(func(t *testing.T, line string) {
		g, err := DecodeGrant(line)
		if err != nil {
			return
		}
		if _, err := DecodeGrant(g.Encode()); err != nil {
			t.Fatalf("accepted grant does not round-trip: %v", err)
		}
	})
}

func FuzzDecodeLocal(f *testing.F) {
	f.Add(encodeLocal(&local{V: 1, Machine: logs.ID{1}, Seed: []byte{1}, StateKey: []byte{2}}))
	f.Fuzz(func(t *testing.T, b []byte) {
		l, err := decodeLocal(b)
		if err != nil {
			return
		}
		if _, err := decodeLocal(encodeLocal(l)); err != nil {
			t.Fatalf("accepted identity file does not round-trip: %v", err)
		}
	})
}

var fuzzKey = crypto.Secret(bytes.Repeat([]byte{7}, 32))

func FuzzOpenState(f *testing.F) {
	s := validState()
	s.Holder = logs.ID{9}
	f.Add(sealState(fuzzKey, s))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = openState(fuzzKey, logs.ID{9}, b)
	})
}

func FuzzOpenCache(f *testing.F) {
	e := &Entry{Vault: logs.ID{2}, Head: logs.Hash{1}, Fetched: 1, TTL: 2, Secrets: []Secret{{Item: logs.ID{1},
		Name: "A", Fields: []Field{{Kind: "api-key", Value: "x"}}}}}
	f.Add(sealCache(fuzzKey, logs.ID{1}, e))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = openCache(fuzzKey, logs.ID{1}, logs.ID{2}, b)
	})
}
