package items

import "testing"

// TestPwChanged: pw_changed is allowed only in login items (IT-11, IT-14), round-trips, is absent when unknown (an
// encoded zero is not canonical) and is not part of the diff (it changes with a password field).
func TestPwChanged(t *testing.T) {
	for typ := range typeSpecs {
		q := &Plain{Type: typ, PwChanged: 1}
		switch typ {
		case TypeTOTP:
			q.TOTP = &TOTP{Secret: []byte{1}}
		case TypeFile:
			q.Attachments = []AttachmentRef{{ID: ID{1}, Name: "a", MediaType: "b", Chunks: 1, Hashes: []Hash{{}},
				Key: make([]byte, wrappedKeySize)}}
		}
		_, err := q.encode()
		if (err == nil) != (typ == TypeLogin) {
			t.Errorf("%s with pw_changed: %v", typ, err)
		}
	}
	p := &Plain{Type: TypeLogin, Fields: []Field{{Kind: KindPassword, Value: "x"}}, PwChanged: 1_700_000_000}
	b, err := p.encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParsePlain(b)
	if err != nil || got.PwChanged != 1_700_000_000 {
		t.Fatalf("parse: %v %+v", err, got)
	}
	if _, err := ParsePlain(encode(t, map[string]any{"type": TypeLogin, "pw_changed": uint64(0)})); err == nil {
		t.Fatal("pw_changed 0 accepted")
	}
	q := *p
	q.PwChanged = 5
	if cs := Diff(p, &q); len(cs) != 0 {
		t.Fatalf("diff lists pw_changed: %v", cs)
	}
}
