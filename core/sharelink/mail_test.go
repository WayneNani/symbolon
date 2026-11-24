package sharelink

import (
	"bytes"
	"encoding/base64"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/mailconfirm"
)

// TestEmailModes covers modes 0x03 and 0x04 (spec 18 MC-1, MC-2, MC-4): the fragment round trip, the sealed address
// that opens only under the recipient's K_mail, and keys that differ from the same link without email.
func TestEmailModes(t *testing.T) {
	for _, c := range []struct {
		password string
		mode     byte
	}{{"", ModeEmail}, {"Zweiter Kanal 7", ModeEmailPassword}} {
		o := opts(c.password)
		o.Email = "Jo@Mail.Example.ORG"
		s := create(t, testContent, o)
		if !s.Link.Email || s.Link.Password != (c.password != "") {
			t.Fatalf("link flags %+v", s.Link)
		}
		f := s.Link.Fragment()
		raw, _ := decodeFragment(f)
		if raw[0] != c.mode {
			t.Fatalf("mode byte %#x, want %#x", raw[0], c.mode)
		}
		l, err := ParseFragment(f)
		if err != nil || !l.Email || l.Password != s.Link.Password {
			t.Fatalf("parse: %+v %v", l, err)
		}
		if len(s.Mail) != MailSize {
			t.Fatalf("sealed address of %d bytes", len(s.Mail))
		}
		op := opener(t, l, c.password)
		got, err := mailconfirm.Open(op.MailKey(), mailconfirm.KindShare, l.ID, s.Mail)
		if err != nil || got != "Jo@mail.example.org" {
			t.Fatalf("address %q, %v", got, err)
		}
		if _, _, err := op.Open(s.Meta, s.Blob); err != nil {
			t.Fatal(err)
		}
		// the same link key without the email bit derives other keys: the email bit is bound (MC-1)
		plain := l
		plain.Email = false
		op2 := opener(t, plain, c.password)
		if bytes.Equal(op2.Access(), op.Access()) {
			t.Fatal("access secret independent of the email bit")
		}
		if _, _, err := op2.Open(s.Meta, s.Blob); err == nil {
			t.Fatal("a ciphertext of an email link opened without the email bit")
		}
		if op2.MailKey() != nil {
			t.Fatal("mail key for a link without email")
		}
	}
}

func TestCreateWithoutEmail(t *testing.T) {
	s := create(t, testContent, opts(""))
	if s.Mail != nil || s.Link.Email {
		t.Fatal("email data without an address")
	}
}

func TestCreateBadEmail(t *testing.T) {
	o := opts("")
	o.Email = "not an address"
	_, err := Create(testContent, o)
	wantErr(t, err, mailconfirm.ErrAddress)
}

// TestKeyScheduleExtension: for modes 0x01 and 0x02 the first 64 bytes of the 96-byte HKDF output are those of the
// 64-byte output of draft 1, so existing links and vectors keep their keys (MC-2).
func TestKeyScheduleExtension(t *testing.T) {
	l := Link{Key: bytes.Repeat([]byte{3}, KeySize)}
	k, err := deriveKeys(l, "")
	if err != nil {
		t.Fatal(err)
	}
	okm, err := crypto.HKDF(l.Key, l.ID[:], append(crypto.Label(labelKey), ModePlain), 2*KeySize)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k.enc, okm[:KeySize]) || !bytes.Equal(k.access, okm[KeySize:]) {
		t.Fatal("K or A changed")
	}
}

func decodeFragment(f string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(f) }
