package requestlink

import (
	"bytes"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/linkkey"
)

func FuzzParseFragment(f *testing.F) {
	f.Add(Link{Base: linkkey.Base{Key: bytes.Repeat([]byte{1}, KeySize)}}.Fragment())
	f.Add(Link{Base: linkkey.Base{Key: bytes.Repeat([]byte{2}, KeySize), Password: true}, Pin: [PinSize]byte{3}}.Fragment())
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

func FuzzParseTerms(f *testing.F) {
	b, _ := cbor.Marshal(validTerms())
	f.Add(b)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := ParseTerms(b)
		if err != nil {
			return
		}
		again, _ := cbor.Marshal(m)
		if !bytes.Equal(again, b) {
			t.Fatal("accepted terms are not canonical")
		}
	})
}

// FuzzSubmitterOpen feeds server-controlled terms and sealed forms to the submitter side of a fixed link.
func FuzzSubmitterOpen(f *testing.F) {
	r := create(f, opts(""))
	s := submitter(f, r.Link, "")
	f.Add(r.Terms, r.Blob)
	f.Add([]byte{}, []byte{})
	f.Fuzz(func(t *testing.T, terms, blob []byte) {
		tm, form, err := s.Open(terms, blob)
		if err != nil {
			return
		}
		if !bytes.Equal(tm.ID, r.Link.ID[:]) || len(form.Fields) < 1 {
			t.Fatal("accepted a request of another link or an empty form")
		}
	})
}

// FuzzOpenState feeds server-controlled stored states to the requester.
func FuzzOpenState(f *testing.F) {
	r := create(f, opts(""))
	f.Add(r.State)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, stored []byte) {
		in, err := OpenState(stored, r.Link.ID, testOwner.Account, akOf)
		if err != nil {
			return
		}
		if in.Vault() != testVault {
			t.Fatal("accepted a state with another target vault")
		}
	})
}

// FuzzInboxOpen feeds server-controlled submissions to the requester's inbox.
func FuzzInboxOpen(f *testing.F) {
	r := create(f, opts(""))
	s := submitter(f, r.Link, "")
	if _, _, err := s.Open(r.Terms, r.Blob); err != nil {
		f.Fatal(err)
	}
	enc, ct, err := s.Seal([]string{"a", "b"})
	if err != nil {
		f.Fatal(err)
	}
	in := inbox(f, r)
	f.Add(enc, ct)
	f.Add([]byte{}, []byte{})
	f.Fuzz(func(t *testing.T, enc, ct []byte) {
		values, err := in.Open(enc, ct)
		if err != nil {
			return
		}
		if len(values) != len(testFields) {
			t.Fatal("accepted a payload of another shape")
		}
	})
}
