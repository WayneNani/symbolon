package harness_test

// Email confirmation of share and request links (spec/18 §10, attack matrix rows "Email confirmation"): an honest
// server releases nothing without the current code mailed to the address the creator sealed; a link holder cannot
// redirect the code, reuse an old one, guess one (5 tries lock the link) or flood the address (limits per link and
// owner, the mailer's own limits per address in server/internal/mailer). A server that skips the check is the
// documented limit: the gate is server-enforced; the content still needs the link.

import (
	"context"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/requestlink"
	"github.com/WayneNani/symbolon/core/sharelink"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

const mailAddress = "jo@example.net"

type mailWorld struct {
	t     *testing.T
	now   uint64
	back  *memserver.Server
	srv   *harness.Server
	owner logs.ID
	links *harness.ShareLinks
	reqs  *harness.RequestLinks
	page  *harness.ShareLinks // the recipient's page (anonymous)
	sub   *harness.RequestLinks
}

func newMailWorld(t *testing.T) *mailWorld {
	w := &mailWorld{t: t, now: shareNow, owner: logs.NewID()}
	w.back = memserver.New(func() uint64 { return w.now })
	w.srv = harness.New(w.back)
	w.links, w.reqs = w.srv.ShareLinks("alice", w.owner), w.srv.RequestLinks("alice", w.owner)
	w.page, w.sub = w.srv.ShareLinks("recipient", logs.ID{}), w.srv.RequestLinks("submitter", logs.ID{})
	return w
}

// share creates a share with email and returns it with the recipient's opener.
func (w *mailWorld) share(views uint64) (*sharelink.Share, *sharelink.Opener) {
	w.t.Helper()
	s, err := sharelink.Create(shareContent, sharelink.Options{Created: w.now, Expires: w.now + 3600, MaxViews: views,
		Email: mailAddress})
	noErr(w.t, err)
	noErr(w.t, w.links.CreateWithMail(context.Background(), s.Link.ID, s.Meta, s.Blob, s.Verifier[:], s.Mail))
	o, err := sharelink.NewOpener(s.Link, "")
	noErr(w.t, err)
	return s, o
}

// lastCode is the code of the newest mail to the address, as the recipient reads it.
func (w *mailWorld) lastCode(link logs.ID) string {
	w.t.Helper()
	mails := w.back.Mails()
	for i := len(mails) - 1; i >= 0; i-- {
		if mails[i].Link == link && mails[i].Address == mailAddress {
			return mails[i].Code
		}
	}
	w.t.Fatal("no mail")
	return ""
}

func otherCode(c string) string {
	if c == "000000" {
		return "000001"
	}
	return "000000"
}

func TestRule_MC_ReleaseWithoutCode(t *testing.T) {
	ctx := context.Background()

	t.Run("honest server: only the current mailed code opens", func(t *testing.T) {
		w := newMailWorld(t)
		s, o := w.share(3)
		_, _, err := w.page.OpenWithCode(ctx, s.Link.ID, o.Access(), "")
		wantShareErr(t, "no code", err, memserver.ErrCode)
		noErr(t, w.page.SendCode(ctx, s.Link.ID, o.Access(), o.MailKey()))
		code := w.lastCode(s.Link.ID)
		_, _, err = w.page.OpenWithCode(ctx, s.Link.ID, o.Access(), otherCode(code))
		wantShareErr(t, "wrong code", err, memserver.ErrCode)
		meta, blob, err := w.page.OpenWithCode(ctx, s.Link.ID, o.Access(), code)
		noErr(t, err)
		if _, _, err := o.Open(meta, blob); err != nil {
			t.Fatal(err)
		}
		_, _, err = w.page.OpenWithCode(ctx, s.Link.ID, o.Access(), code)
		wantShareErr(t, "used code", err, memserver.ErrCode)
		// an expired code
		w.now += 120
		noErr(t, w.page.SendCode(ctx, s.Link.ID, o.Access(), o.MailKey()))
		code = w.lastCode(s.Link.ID)
		w.now += memserver.CodeLifetime
		_, _, err = w.page.OpenWithCode(ctx, s.Link.ID, o.Access(), code)
		wantShareErr(t, "expired code", err, memserver.ErrCode)
	})

	t.Run("the code of another link does not open", func(t *testing.T) {
		w := newMailWorld(t)
		a, ao := w.share(1)
		b, bo := w.share(1)
		noErr(t, w.page.SendCode(ctx, a.Link.ID, ao.Access(), ao.MailKey()))
		noErr(t, w.page.SendCode(ctx, b.Link.ID, bo.Access(), bo.MailKey()))
		codeA, codeB := w.lastCode(a.Link.ID), w.lastCode(b.Link.ID)
		for codeA == codeB { // 10⁻⁶: draw another code for B
			w.now += memserver.CodeSpacing
			noErr(t, w.page.SendCode(ctx, b.Link.ID, bo.Access(), bo.MailKey()))
			codeB = w.lastCode(b.Link.ID)
		}
		_, _, err := w.page.OpenWithCode(ctx, b.Link.ID, bo.Access(), codeA)
		wantShareErr(t, "code of link A on link B", err, memserver.ErrCode)
	})

	t.Run("a forged address key cannot redirect the code", func(t *testing.T) {
		w := newMailWorld(t)
		s, o := w.share(1)
		forged := make([]byte, sharelink.KeySize)
		noErr(t, w.page.SendCode(ctx, s.Link.ID, o.Access(), forged))
		if len(w.back.Mails()) != 0 {
			t.Fatal("a mail went out for a forged K_mail")
		}
		_, _, err := w.page.OpenWithCode(ctx, s.Link.ID, o.Access(), "123456")
		wantShareErr(t, "guessed code", err, memserver.ErrCode)
	})

	t.Run("the page never receives the sealed address", func(t *testing.T) {
		w := newMailWorld(t)
		s, o := w.share(1)
		var seen [][]byte
		w.srv.Add(harness.Mutation{Name: "Record", Sel: harness.Sel{Op: harness.OpOpenShareLink},
			Edit: func(_ harness.Call, p *harness.Payload) { seen = append(seen, p.Bytes...) }})
		noErr(t, w.page.SendCode(ctx, s.Link.ID, o.Access(), o.MailKey()))
		_, _, err := w.page.OpenWithCode(ctx, s.Link.ID, o.Access(), w.lastCode(s.Link.ID))
		noErr(t, err)
		for _, b := range seen {
			if string(b) == string(s.Mail) {
				t.Fatal("the open served the sealed address")
			}
		}
		if len(seen) != 2 {
			t.Fatalf("served %d objects, want meta and blob", len(seen))
		}
	})

	t.Run("request link: no form and no submission without the code", func(t *testing.T) {
		w := newMailWorld(t)
		owner := requestlink.Owner{Account: w.owner, AK: make([]byte, 32), Epoch: 1}
		r, err := requestlink.Create(requestlink.Options{Purpose: "API-Schlüssel", Fields: []requestlink.Field{{Name: "k"}},
			Created: w.now, Expires: w.now + 3600, MaxSubmissions: 2, Email: mailAddress}, owner)
		noErr(t, err)
		noErr(t, w.reqs.CreateWithMail(ctx, r.Link.ID, r.Terms, r.Blob, r.Verifier[:], r.State, r.Mail))
		s, err := requestlink.NewSubmitter(r.Link, "")
		noErr(t, err)
		_, _, err = w.sub.OpenWithCode(ctx, r.Link.ID, s.Access(), "")
		wantShareErr(t, "open without code", err, memserver.ErrCode)
		// a link holder seals with a key of its own choice: still refused without the code
		if _, _, err := s.Open(r.Terms, r.Blob); err != nil {
			t.Fatal(err)
		}
		enc, ct, err := s.Seal([]string{"x"})
		noErr(t, err)
		err = w.sub.SubmitWithCode(ctx, r.Link.ID, s.Access(), "", enc, ct)
		wantShareErr(t, "submit without code", err, memserver.ErrCode)
		noErr(t, w.sub.SendCode(ctx, r.Link.ID, s.Access(), s.MailKey()))
		code := w.lastCode(r.Link.ID)
		_, _, err = w.sub.OpenWithCode(ctx, r.Link.ID, s.Access(), code)
		noErr(t, err)
		w.now += 30 * 60 // the open extended the code for filling in the form
		noErr(t, w.sub.SubmitWithCode(ctx, r.Link.ID, s.Access(), code, enc, ct))
		err = w.sub.SubmitWithCode(ctx, r.Link.ID, s.Access(), code, enc, ct)
		wantShareErr(t, "the code is used by the submission", err, memserver.ErrCode)
	})

	// Documented limit (MC-6, M12 S1): a server that skips the check serves meta and ciphertext to anyone with the
	// access secret. A holder of the link opens them without any code; the server without the link cannot.
	t.Run("server skipping the check (documented limit)", func(t *testing.T) {
		w := newMailWorld(t)
		s, o := w.share(1)
		content, _, err := o.Open(s.Meta, s.Blob) // what a skipping server hands out
		noErr(t, err)
		if content.Fields[0].Value != "s3cret" {
			t.Fatalf("content %+v", content)
		}
		guess := s.Link
		guess.Key = make([]byte, sharelink.KeySize)
		g, err := sharelink.NewOpener(guess, "")
		noErr(t, err)
		if _, _, err := g.Open(s.Meta, s.Blob); !errors.Is(err, sharelink.ErrIntegrity) {
			t.Fatalf("the server without the link: %v", err)
		}
	})
}

func TestAttack_MC_CodeBruteForce(t *testing.T) {
	ctx := context.Background()
	w := newMailWorld(t)
	s, o := w.share(5)
	noErr(t, w.page.SendCode(ctx, s.Link.ID, o.Access(), o.MailKey()))
	code := w.lastCode(s.Link.ID)
	tries := 0
	for guess := 0; tries < memserver.MaxCodeFailures; guess++ {
		g := string(rune('0'+guess/100000%10)) + string(rune('0'+guess/10000%10)) + string(rune('0'+guess/1000%10)) +
			string(rune('0'+guess/100%10)) + string(rune('0'+guess/10%10)) + string(rune('0'+guess%10))
		if g == code {
			continue
		}
		tries++
		_, _, err := w.page.OpenWithCode(ctx, s.Link.ID, o.Access(), g)
		wantShareErr(t, "guess", err, memserver.ErrCode)
	}
	_, _, err := w.page.OpenWithCode(ctx, s.Link.ID, o.Access(), code)
	wantShareErr(t, "the right code after five wrong ones", err, sync.ErrNotFound)
	list, err := w.back.Session(w.owner).ListShareLinks(ctx)
	noErr(t, err)
	if list[0].State != "locked" || list[0].CodeFailures != memserver.MaxCodeFailures {
		t.Fatalf("owner's list %+v", list[0])
	}
	if err := w.page.SendCode(ctx, s.Link.ID, o.Access(), o.MailKey()); !errors.Is(err, sync.ErrNotFound) {
		t.Fatalf("code for a locked link: %v", err)
	}
}

func TestAttack_MC_MailBombing(t *testing.T) {
	ctx := context.Background()

	t.Run("per link: one code per 60 s, ten in all", func(t *testing.T) {
		w := newMailWorld(t)
		s, o := w.share(1)
		noErr(t, w.page.SendCode(ctx, s.Link.ID, o.Access(), o.MailKey()))
		if err := w.page.SendCode(ctx, s.Link.ID, o.Access(), o.MailKey()); !errors.Is(err, sync.ErrRateLimited) {
			t.Fatalf("second code at once: %v", err)
		}
		for i := 1; i < memserver.MaxCodesPerLink; i++ {
			w.now += memserver.CodeSpacing
			noErr(t, w.page.SendCode(ctx, s.Link.ID, o.Access(), o.MailKey()))
		}
		w.now += memserver.CodeSpacing
		if err := w.page.SendCode(ctx, s.Link.ID, o.Access(), o.MailKey()); !errors.Is(err, sync.ErrRateLimited) {
			t.Fatalf("eleventh code: %v", err)
		}
		if n := len(w.back.Mails()); n != memserver.MaxCodesPerLink {
			t.Fatalf("%d mails for one link", n)
		}
	})

	t.Run("a link observer without the password sends nothing", func(t *testing.T) {
		w := newMailWorld(t)
		s, err := sharelink.Create(shareContent, sharelink.Options{Password: "zweiter Kanal", Created: w.now,
			Expires: w.now + 3600, MaxViews: 1, Email: mailAddress})
		noErr(t, err)
		noErr(t, w.links.CreateWithMail(ctx, s.Link.ID, s.Meta, s.Blob, s.Verifier[:], s.Mail))
		guess, err := sharelink.NewOpener(s.Link, "falsch")
		noErr(t, err)
		if err := w.page.SendCode(ctx, s.Link.ID, guess.Access(), guess.MailKey()); !errors.Is(err, sync.ErrForbidden) {
			t.Fatalf("code with a wrong password: %v", err)
		}
		if len(w.back.Mails()) != 0 {
			t.Fatal("mail without the password")
		}
	})

	t.Run("per owner: 20 codes a day over all its links", func(t *testing.T) {
		w := newMailWorld(t)
		for i := range memserver.MaxCodesPerOwner {
			s, o := w.share(1)
			if err := w.page.SendCode(ctx, s.Link.ID, o.Access(), o.MailKey()); err != nil {
				t.Fatalf("code %d: %v", i, err)
			}
		}
		s, o := w.share(1)
		if err := w.page.SendCode(ctx, s.Link.ID, o.Access(), o.MailKey()); !errors.Is(err, sync.ErrRateLimited) {
			t.Fatalf("21st code of one owner: %v", err)
		}
		w.now += 24 * 3600
		s2, o2 := w.share(1)
		noErr(t, w.page.SendCode(ctx, s2.Link.ID, o2.Access(), o2.MailKey()))
	})

	t.Run("globally: 200 queued jobs", func(t *testing.T) {
		w := newMailWorld(t)
		for owner := range memserver.MaxQueuedMailJobs / memserver.MaxCodesPerOwner {
			w.owner = logs.NewID()
			w.links = w.srv.ShareLinks("owner", w.owner)
			for range memserver.MaxCodesPerOwner {
				s, o := w.share(1)
				if err := w.page.SendCode(ctx, s.Link.ID, o.Access(), o.MailKey()); err != nil {
					t.Fatalf("owner %d: %v", owner, err)
				}
			}
		}
		w.owner = logs.NewID()
		w.links = w.srv.ShareLinks("late", w.owner)
		s, o := w.share(1)
		if err := w.page.SendCode(ctx, s.Link.ID, o.Access(), o.MailKey()); !errors.Is(err, sync.ErrRateLimited) {
			t.Fatalf("201st queued job: %v", err)
		}
	})

	t.Run("email confirmation off", func(t *testing.T) {
		w := newMailWorld(t)
		w.back.DisableMailConfirm()
		s, err := sharelink.Create(shareContent, sharelink.Options{Created: w.now, Expires: w.now + 3600, MaxViews: 1,
			Email: mailAddress})
		noErr(t, err)
		if err := w.links.CreateWithMail(ctx, s.Link.ID, s.Meta, s.Blob, s.Verifier[:], s.Mail); !errors.Is(err, memserver.ErrNoMail) {
			t.Fatalf("link with email while off: %v", err)
		}
	})
}
