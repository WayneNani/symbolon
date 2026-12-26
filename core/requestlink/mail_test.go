package requestlink

import (
	"bytes"
	"testing"

	"github.com/WayneNani/symbolon/core/mailconfirm"
)

// TestEmailModes covers modes 0x03 and 0x04 (18 MC-1, MC-2, MC-4): the fragment round trip, the sealed address that
// opens only under the submitter's K_mail, and keys bound to the email bit.
func TestEmailModes(t *testing.T) {
	for _, c := range []struct {
		password string
		mode     byte
	}{{"", ModeEmail}, {"Zweiter Kanal 7", ModeEmailPassword}} {
		o := opts(c.password)
		o.Email = "Jo@Mail.Example.ORG"
		r := create(t, o)
		if !r.Link.Email || r.Link.Password != (c.mode == ModeEmailPassword) {
			t.Fatalf("link %+v", r.Link)
		}
		l, err := ParseFragment(r.Link.Fragment())
		if err != nil || !l.Email || l.Pin != r.Link.Pin {
			t.Fatalf("parse: %v", err)
		}
		if len(r.Mail) != MailSize {
			t.Fatalf("sealed address of %d bytes", len(r.Mail))
		}
		s := submitter(t, l, c.password)
		got, err := mailconfirm.Open(s.MailKey(), mailconfirm.KindRequest, l.ID, r.Mail)
		if err != nil || got != "Jo@mail.example.org" {
			t.Fatalf("address %q, %v", got, err)
		}
		if _, err := mailconfirm.Open(s.MailKey(), mailconfirm.KindShare, l.ID, r.Mail); err == nil {
			t.Fatal("a request link's address opened as a share link's")
		}
		if _, _, err := s.Open(r.Terms, r.Blob); err != nil {
			t.Fatal(err)
		}
		plain := l
		plain.Email = false
		s2 := submitter(t, plain, c.password)
		if bytes.Equal(s2.Access(), s.Access()) {
			t.Fatal("access secret independent of the email bit")
		}
		if _, _, err := s2.Open(r.Terms, r.Blob); err == nil {
			t.Fatal("a form of an email link opened without the email bit")
		}
		if s2.MailKey() != nil {
			t.Fatal("mail key for a link without email")
		}
	}
	r := create(t, opts(""))
	if r.Mail != nil || r.Link.Email {
		t.Fatal("email data without an address")
	}
	o := opts("")
	o.Email = "nope"
	_, err := Create(o, testOwner)
	wantErr(t, err, mailconfirm.ErrAddress)
}
