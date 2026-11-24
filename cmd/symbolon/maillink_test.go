package main

import (
	"context"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/requestlink"
	"github.com/WayneNani/symbolon/core/sharelink"
)

// TestEmailLinksCLI: share-link create --email and request-link create --email (spec/18 §10): the address is
// checked before anything is created, sealed into the link, the recipient confirms it with the mailed code; the
// lists show the email column; a server without email confirmation is reported.
func TestEmailLinksCLI(t *testing.T) {
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("s3cret pw\n", "item", "add", "--title", "Router", "--username", "admin", "--password")

	if r := a.run("", "share-link", "create", "Router", "--email", "not an address"); r.code == 0 ||
		!strings.Contains(r.err, "--email") {
		t.Fatalf("invalid address: %+v", r)
	}
	r := a.run("", "share-link", "create", "Router", "--email", " Jo@Example.NET ")
	if r.code != 0 || !strings.Contains(r.err, "must confirm Jo@example.net") || !strings.Contains(r.err, "do not send the link to that mailbox") {
		t.Fatalf("create: %+v", r)
	}
	prefix := origin + sharelink.Path + "#"
	l, err := sharelink.ParseFragment(strings.TrimPrefix(strings.TrimSpace(r.out), prefix))
	noErr(t, err)
	if !l.Email {
		t.Fatal("link without the email bit")
	}
	o, err := sharelink.NewOpener(l, "")
	noErr(t, err)
	ctx := context.Background()
	page := w.srv.Session(logs.ID{})
	if _, _, err := page.OpenShareLink(ctx, l.ID, o.Access(), ""); err == nil {
		t.Fatal("opened without code")
	}
	noErr(t, page.SendShareLinkCode(ctx, l.ID, o.Access(), o.MailKey()))
	mails := w.srv.Mails()
	if len(mails) != 1 || mails[0].Address != "Jo@example.net" {
		t.Fatalf("mails %+v", mails)
	}
	meta, blob, err := page.OpenShareLink(ctx, l.ID, o.Access(), mails[0].Code)
	noErr(t, err)
	if _, _, err := o.Open(meta, blob); err != nil {
		t.Fatal(err)
	}
	if out := a.must("", "share-link", "list"); !strings.Contains(out, "EMAIL") || !strings.Contains(out, "1 sent, 0 wrong") {
		t.Fatalf("list: %q", out)
	}
	if out := a.must("", "share-link", "create", "Router"); strings.Contains(out, "confirm") {
		t.Fatalf("no email: %q", out)
	}
	if out := a.must("", "share-link", "list"); !strings.Contains(out, "  -\\n") && !strings.Contains(out, "  -\n") {
		t.Fatalf("list without email: %q", out)
	}

	r = a.run("", "request-link", "create", "--purpose", "API-Schlüssel", "--email", "ann@example.org")
	if r.code != 0 || !strings.Contains(r.err, "the submitter must confirm ann@example.org") {
		t.Fatalf("request create: %+v", r)
	}
	rl, err := requestlink.ParseFragment(strings.TrimPrefix(strings.TrimSpace(r.out), origin+requestlink.Path+"#"))
	noErr(t, err)
	if !rl.Email {
		t.Fatal("request link without the email bit")
	}
	if out := a.must("", "request-link", "list"); !strings.Contains(out, "0 sent, 0 wrong") {
		t.Fatalf("request list: %q", out)
	}
	if r := a.run("", "request-link", "create", "--purpose", "x", "--email", "x@y"); r.code == 0 {
		t.Fatalf("invalid request address: %+v", r)
	}

	// a server without email confirmation
	w.srv.DisableMailConfirm()
	if r := a.run("", "share-link", "create", "Router", "--email", "jo@example.net"); r.code == 0 ||
		!strings.Contains(r.err, "does not offer email confirmation") {
		t.Fatalf("server without email confirmation: %+v", r)
	}
	if r := a.run("", "request-link", "create", "--purpose", "x", "--email", "jo@example.net"); r.code == 0 ||
		!strings.Contains(r.err, "does not offer email confirmation") {
		t.Fatalf("server without email confirmation: %+v", r)
	}
}
