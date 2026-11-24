package memserver_test

import (
	"context"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sharelink"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// TestShareLinkRules checks the share-link rules of server/ that memserver mirrors (spec/08 §5).
func TestShareLinkRules(t *testing.T) {
	ctx := context.Background()
	now := uint64(1000)
	s := memserver.New(func() uint64 { return now })
	a, b := s.Session(logs.ID{1}), s.Session(logs.ID{2})
	mk := func(views uint64, lifetime uint64) *sharelink.Share {
		sh, err := sharelink.Create(sharelink.Content{Fields: []sharelink.Field{{Name: "n", Value: "v"}}},
			sharelink.Options{Created: now, Expires: now + lifetime, MaxViews: views})
		if err != nil {
			t.Fatal(err)
		}
		return sh
	}
	access := func(sh *sharelink.Share) []byte {
		o, err := sharelink.NewOpener(sh.Link, "")
		if err != nil {
			t.Fatal(err)
		}
		return o.Access()
	}
	sh := mk(2, 60)
	is(t, "garbage meta", a.CreateShareLink(ctx, sh.Link.ID, []byte{1}, sh.Blob, sh.Verifier[:], nil), sync.ErrInvalid)
	is(t, "other id", a.CreateShareLink(ctx, logs.ID{9}, sh.Meta, sh.Blob, sh.Verifier[:], nil), sync.ErrInvalid)
	is(t, "short verifier", a.CreateShareLink(ctx, sh.Link.ID, sh.Meta, sh.Blob, sh.Verifier[:5], nil), sync.ErrInvalid)
	is(t, "create", a.CreateShareLink(ctx, sh.Link.ID, sh.Meta, sh.Blob, sh.Verifier[:], nil), nil)
	is(t, "same id", b.CreateShareLink(ctx, sh.Link.ID, sh.Meta, sh.Blob, sh.Verifier[:], nil), sync.ErrConflict)
	_, _, err := b.OpenShareLink(ctx, sh.Link.ID, make([]byte, 32), "")
	is(t, "wrong access", err, sync.ErrForbidden)
	for range 2 {
		if _, _, err := b.OpenShareLink(ctx, sh.Link.ID, access(sh), ""); err != nil {
			t.Fatal(err)
		}
	}
	_, _, err = b.OpenShareLink(ctx, sh.Link.ID, access(sh), "")
	is(t, "third view", err, sync.ErrNotFound)
	is(t, "foreign revoke", b.RevokeShareLink(ctx, sh.Link.ID), sync.ErrNotFound)
	list, _ := a.ListShareLinks(ctx)
	if len(list) != 1 || list[0].State != "consumed" || list[0].Failed != 1 || len(list[0].Views) != 2 {
		t.Fatalf("list %+v", list)
	}

	exp := mk(1, 60)
	is(t, "create exp", a.CreateShareLink(ctx, exp.Link.ID, exp.Meta, exp.Blob, exp.Verifier[:], nil), nil)
	now += 61
	_, _, err = b.OpenShareLink(ctx, exp.Link.ID, access(exp), "")
	is(t, "expired", err, sync.ErrNotFound)
	late, err := sharelink.Create(sharelink.Content{Fields: []sharelink.Field{{Name: "n"}}},
		sharelink.Options{Created: now - 120, Expires: now - 60, MaxViews: 1})
	if err != nil {
		t.Fatal(err)
	}
	is(t, "expired on creation", a.CreateShareLink(ctx, late.Link.ID, late.Meta, late.Blob, late.Verifier[:], nil), sync.ErrInvalid)

	lock := mk(1, 3600)
	is(t, "create lock", a.CreateShareLink(ctx, lock.Link.ID, lock.Meta, lock.Blob, lock.Verifier[:], nil), nil)
	for range memserver.MaxShareLinkFailure {
		_, _, err := b.OpenShareLink(ctx, lock.Link.ID, make([]byte, 32), "")
		is(t, "wrong access", err, sync.ErrForbidden)
	}
	_, _, err = b.OpenShareLink(ctx, lock.Link.ID, access(lock), "")
	is(t, "locked", err, sync.ErrNotFound)

	rev := mk(1, 3600)
	is(t, "create rev", a.CreateShareLink(ctx, rev.Link.ID, rev.Meta, rev.Blob, rev.Verifier[:], nil), nil)
	is(t, "revoke", a.RevokeShareLink(ctx, rev.Link.ID), nil)
	list, _ = a.ListShareLinks(ctx)
	states := map[string]int{}
	for _, l := range list {
		states[l.State]++
	}
	if states["consumed"] != 1 || states["expired"] != 1 || states["locked"] != 1 || states["revoked"] != 1 {
		t.Fatalf("states %v", states)
	}
	clone := s.Clone()
	if got, _ := clone.Session(logs.ID{1}).ListShareLinks(ctx); len(got) != 4 {
		t.Fatalf("clone has %d shares", len(got))
	}
	for range memserver.MaxOpenShareLinks {
		x := mk(1, 3600)
		if err := a.CreateShareLink(ctx, x.Link.ID, x.Meta, x.Blob, x.Verifier[:], nil); err != nil {
			t.Fatal(err)
		}
	}
	x := mk(1, 3600)
	is(t, "too many", a.CreateShareLink(ctx, x.Link.ID, x.Meta, x.Blob, x.Verifier[:], nil), sync.ErrRateLimited)
}
