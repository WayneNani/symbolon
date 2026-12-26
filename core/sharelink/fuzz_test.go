package sharelink

import (
	"bytes"
	"testing"

	"github.com/WayneNani/symbolon/core/linkkey"
)

func FuzzParseFragment(f *testing.F) {
	f.Add(Link{Base: linkkey.Base{Key: bytes.Repeat([]byte{1}, KeySize)}}.Fragment())
	f.Add(Link{Base: linkkey.Base{Key: bytes.Repeat([]byte{2}, KeySize), Password: true}}.Fragment())
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		l, err := ParseFragment(s)
		if err != nil {
			return
		}
		if l.Fragment() != s {
			t.Fatalf("accepted fragment does not round-trip: %q", s)
		}
	})
}

func FuzzParseMeta(f *testing.F) {
	m := validMeta()
	b, _ := marshalMeta(m)
	f.Add(b)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := ParseMeta(b)
		if err != nil {
			return
		}
		again, _ := marshalMeta(m)
		if !bytes.Equal(again, b) {
			t.Fatal("accepted meta is not canonical")
		}
	})
}

// FuzzOpen feeds server-controlled meta and ciphertext to the recipient side of a fixed link.
func FuzzOpen(f *testing.F) {
	s, err := Create(testContent, opts(""))
	if err != nil {
		f.Fatal(err)
	}
	o, err := NewOpener(s.Link, "")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(s.Meta, s.Blob)
	f.Add([]byte{}, []byte{})
	f.Fuzz(func(t *testing.T, meta, blob []byte) {
		c, m, err := o.Open(meta, blob)
		if err != nil {
			return
		}
		if !bytes.Equal(m.ID, s.Link.ID[:]) || len(c.Fields) < 1 {
			t.Fatal("accepted a share of another link or empty content")
		}
	})
}
