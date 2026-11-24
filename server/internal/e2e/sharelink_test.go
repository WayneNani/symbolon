package e2e_test

import (
	"errors"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/sharelink"
	"github.com/WayneNani/symbolon/core/sync"
)

// TestShareLinkEndToEnd: a device creates a share link with a password over TLS and Postgres; an anonymous
// recipient derives the access secret, opens and decrypts it; the view limit, the failed-attempt counter and the
// owner's revocation are enforced by the real server (spec/08).
func TestShareLinkEndToEnd(t *testing.T) {
	w := newWorld(t)
	alice := w.newAccount("alice")
	now := uint64(time.Now().Unix())
	content := sharelink.Content{Title: "Router web-01", Fields: []sharelink.Field{
		{Name: "user", Value: "admin"}, {Name: "password", Value: "correct horse", Concealed: true}}}
	s, err := sharelink.Create(content, sharelink.Options{Password: "call me for it", Created: now, Expires: now + 3600, MaxViews: 2})
	ok(t, err)
	ok(t, alice.s.CreateShareLink(w.ctx, s.Link.ID, s.Meta, s.Blob, s.Verifier[:], nil))

	// The recipient has only the URL and the password.
	l, err := sharelink.ParseFragment(s.Link.Fragment())
	ok(t, err)
	recipient := w.cl.Anonymous()
	wrong, err := sharelink.NewOpener(l, "call me for its")
	ok(t, err)
	if _, _, err := recipient.OpenShareLink(w.ctx, l.ID, wrong.Access(), ""); !errors.Is(err, sync.ErrForbidden) {
		t.Fatalf("wrong password: %v", err)
	}
	o, err := sharelink.NewOpener(l, "call me for it")
	ok(t, err)
	for i := range 2 {
		meta, blob, err := recipient.OpenShareLink(w.ctx, l.ID, o.Access(), "")
		ok(t, err)
		got, m, err := o.Open(meta, blob)
		ok(t, err)
		if got.Fields[1].Value != "correct horse" || m.MaxViews != 2 {
			t.Fatalf("view %d: %+v", i, got)
		}
	}
	if _, _, err := recipient.OpenShareLink(w.ctx, l.ID, o.Access(), ""); !errors.Is(err, sync.ErrNotFound) {
		t.Fatalf("third view: %v", err)
	}
	links, err := alice.s.ListShareLinks(w.ctx)
	ok(t, err)
	if len(links) != 1 || links[0].State != "consumed" || len(links[0].Views) != 2 || links[0].Failed != 1 {
		t.Fatalf("owner's list: %+v", links)
	}

	r, err := sharelink.Create(content, sharelink.Options{Created: now, Expires: now + 3600, MaxViews: 1})
	ok(t, err)
	ok(t, alice.s.CreateShareLink(w.ctx, r.Link.ID, r.Meta, r.Blob, r.Verifier[:], nil))
	ok(t, alice.s.RevokeShareLink(w.ctx, r.Link.ID))
	ro, err := sharelink.NewOpener(r.Link, "")
	ok(t, err)
	if _, _, err := recipient.OpenShareLink(w.ctx, r.Link.ID, ro.Access(), ""); !errors.Is(err, sync.ErrNotFound) {
		t.Fatalf("revoked: %v", err)
	}
}
