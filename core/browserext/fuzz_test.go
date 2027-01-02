package browserext

import (
	"bytes"
	"testing"
)

// The parsers take bytes from the browser, the host and the socket (14 §5, §6): they must never panic, and what
// they accept must encode back to an equivalent message.

func FuzzParseFromExtension(f *testing.F) {
	for _, m := range examples() {
		f.Add(m.Marshal())
	}
	f.Add([]byte(`{"t":"req","c":01,"box":""}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := ParseFromExtension(b)
		if err != nil {
			return
		}
		again, err := ParseFromExtension(m.Marshal())
		if err != nil || !bytes.Equal(again.Marshal(), m.Marshal()) {
			t.Fatalf("round trip of %q", b)
		}
	})
}

func FuzzParseFromApp(f *testing.F) {
	for _, m := range examples() {
		f.Add(m.Marshal())
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := ParseFromApp(b)
		if err != nil {
			return
		}
		again, err := ParseFromApp(m.Marshal())
		if err != nil || !bytes.Equal(again.Marshal(), m.Marshal()) {
			t.Fatalf("round trip of %q", b)
		}
		_, _ = ParseAttach(b)
	})
}

func FuzzParseRequest(f *testing.F) {
	f.Add([]byte(`{"op":"candidates","origin":"https://example.org"}`))
	f.Add([]byte(`{"op":"save","origin":"https://example.org","title":"t","username":"u","password":"p"}`))
	f.Add([]byte(`{"op":"status"}`))
	f.Add([]byte(`{"op":"passkey-begin","origin":"https://example.org","kind":"get","request":"{}"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := ParseRequest(b)
		if err != nil || len(r.Marshal()) > MaxRequest { // the encoder escapes more than the sender has to
			return
		}
		again, err := ParseRequest(r.Marshal())
		if err != nil || again.Op != r.Op || again.Options != r.Options || again.Password != r.Password || again.Origin != r.Origin {
			t.Fatalf("round trip of %q", b)
		}
	})
}
