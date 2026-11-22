package logs

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// frame concatenates encoded entries with 4-byte length prefixes (fuzz input format for sequences).
func frame(es []*Entry) []byte {
	var out []byte
	for _, e := range es {
		b := e.Encode()
		out = binary.BigEndian.AppendUint32(out, uint32(len(b))) //nolint:gosec // test data
		out = append(out, b...)
	}
	return out
}

// unframe splits fuzz input into decoded entries; undecodable frames are skipped.
func unframe(b []byte) []*Entry {
	var out []*Entry
	for len(b) >= 4 {
		n := int(binary.BigEndian.Uint32(b))
		b = b[4:]
		if n > len(b) {
			break
		}
		if e, err := Decode(b[:n]); err == nil {
			out = append(out, e)
		}
		b = b[n:]
	}
	return out
}

func FuzzDecodeEntry(f *testing.F) {
	a := newAcct(&testing.T{}, 900)
	a.addAuthority("p1", AuthorityPasskey, "d0")
	for _, e := range a.entries {
		f.Add(e.Encode())
	}
	f.Add([]byte{0xa0})
	f.Fuzz(func(t *testing.T, b []byte) {
		e, err := Decode(b)
		if err != nil {
			return
		}
		if !bytes.Equal(e.Encode(), b) {
			t.Fatal("decoded entry does not re-encode to its input")
		}
		_ = e.Hash()
	})
}

func FuzzReplayAccount(f *testing.F) {
	a := newAcct(&testing.T{}, 920)
	a.addAuthority("p1", AuthorityPasskey, "d0")
	a.addAuthority("r1", AuthorityRecovery, "p1")
	a.remove("p1", "d0")
	a.rotate("d0")
	f.Add(frame(a.entries))
	f.Add(frame(a.entries[1:]))
	id := a.id
	f.Fuzz(func(t *testing.T, b []byte) {
		es := unframe(b)
		l, err := ReplayAccount(id, es)
		if err == nil {
			if l.Len() != uint64(len(es)) {
				t.Fatal("accepted log has a different length")
			}
		}
		_ = l.Sync(es)
		_, _ = l.Resolve(es)
	})
}

func FuzzReplayVault(f *testing.F) {
	w := sharedVault(&testing.T{})
	w.add(TypeRevoke, RevokeBody{Principal: w.accts["carol"].id}, "alice")
	f.Add(frame(w.entries))
	f.Fuzz(func(t *testing.T, b []byte) {
		v, _ := ReplayVault(w.log.ID, w.dir, unframe(b))
		_ = v.Head()
	})
}

func FuzzReplayOrg(f *testing.F) {
	w := sharedOrg(&testing.T{})
	f.Add(frame(w.entries))
	f.Fuzz(func(t *testing.T, b []byte) {
		o, _ := ReplayOrg(w.log.ID, w.dir, unframe(b))
		_ = o.Head()
	})
}

func FuzzOpenAK(f *testing.F) {
	t := &testing.T{}
	a, l := akAccount(t)
	add := a.entries[2].Hash()
	f.Add(seal(t, a.keys["p1"], a.keys["d1"].Bundle(), AKContextBytes(a.id, add, nil), AKPayload{AK: ak(0)}))
	f.Fuzz(func(t *testing.T, env []byte) {
		_, _, _ = l.OpenAK(a.keys["d1"], add, nil, env)
	})
}
