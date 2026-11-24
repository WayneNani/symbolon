package memserver_test

import (
	"bytes"
	"context"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/requestlink"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// TestRequestLinkRules checks the request-link rules of server/ that memserver mirrors (spec/18 §7).
func TestRequestLinkRules(t *testing.T) {
	ctx := context.Background()
	now := uint64(1_800_000_000)
	s := memserver.New(func() uint64 { return now })
	a, b := s.Session(logs.ID{1}), s.Session(logs.ID{2})
	owner := requestlink.Owner{AK: crypto.Secret(bytes.Repeat([]byte{1}, 32))}
	mk := func(max, lifetime uint64) *requestlink.Request {
		r, err := requestlink.Create(requestlink.Options{Purpose: "p", Fields: []requestlink.Field{{Name: "n"}},
			Created: now, Expires: now + lifetime, MaxSubmissions: max}, owner)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	create := func(r *requestlink.Request) error {
		return a.CreateRequestLink(ctx, r.Link.ID, r.Terms, r.Blob, r.Verifier[:], r.State, nil)
	}
	submit := func(r *requestlink.Request) (access, enc, ct []byte) {
		sub, err := requestlink.NewSubmitter(r.Link, "")
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := sub.Open(r.Terms, r.Blob); err != nil {
			t.Fatal(err)
		}
		enc, ct, err = sub.Seal([]string{"v"})
		if err != nil {
			t.Fatal(err)
		}
		return sub.Access(), enc, ct
	}
	r := mk(2, 60)
	is(t, "garbage terms", a.CreateRequestLink(ctx, r.Link.ID, []byte{1}, r.Blob, r.Verifier[:], r.State, nil), sync.ErrInvalid)
	is(t, "other id", a.CreateRequestLink(ctx, logs.ID{9}, r.Terms, r.Blob, r.Verifier[:], r.State, nil), sync.ErrInvalid)
	is(t, "short verifier", a.CreateRequestLink(ctx, r.Link.ID, r.Terms, r.Blob, r.Verifier[:5], r.State, nil), sync.ErrInvalid)
	is(t, "no state", a.CreateRequestLink(ctx, r.Link.ID, r.Terms, r.Blob, r.Verifier[:], nil, nil), sync.ErrInvalid)
	is(t, "create", create(r), nil)
	is(t, "same id", b.CreateRequestLink(ctx, r.Link.ID, r.Terms, r.Blob, r.Verifier[:], r.State, nil), sync.ErrConflict)
	access, enc, ct := submit(r)
	_, _, err := b.OpenRequestLink(ctx, r.Link.ID, make([]byte, 32), "")
	is(t, "wrong access", err, sync.ErrForbidden)
	terms, blob, err := b.OpenRequestLink(ctx, r.Link.ID, access, "")
	if err != nil || !bytes.Equal(terms, r.Terms) || !bytes.Equal(blob, r.Blob) {
		t.Fatalf("open: %v", err)
	}
	is(t, "short ciphertext", b.SubmitRequestLink(ctx, r.Link.ID, access, "", enc, ct[:10]), sync.ErrInvalid)
	for range 2 {
		is(t, "submit", b.SubmitRequestLink(ctx, r.Link.ID, access, "", enc, ct), nil)
	}
	is(t, "third submission", b.SubmitRequestLink(ctx, r.Link.ID, access, "", enc, ct), sync.ErrNotFound)
	is(t, "foreign revoke", b.RevokeRequestLink(ctx, r.Link.ID), sync.ErrNotFound)
	_, _, err = b.RequestInbox(ctx, r.Link.ID)
	is(t, "foreign inbox", err, sync.ErrNotFound)
	is(t, "foreign delete", b.DeleteRequestSubmission(ctx, r.Link.ID, 1), sync.ErrNotFound)
	state, subs, err := a.RequestInbox(ctx, r.Link.ID)
	if err != nil || !bytes.Equal(state, r.State) || len(subs) != 2 || subs[1].Seq != 2 || subs[0].Received != now {
		t.Fatalf("inbox: %+v %v", subs, err)
	}
	is(t, "delete", a.DeleteRequestSubmission(ctx, r.Link.ID, 1), nil)
	is(t, "delete again", a.DeleteRequestSubmission(ctx, r.Link.ID, 1), sync.ErrNotFound)
	list, _ := a.ListRequestLinks(ctx)
	if len(list) != 1 || list[0].State != "used" || list[0].Failed != 1 || list[0].Submissions != 2 || list[0].Pending != 1 {
		t.Fatalf("list %+v", list)
	}

	exp := mk(1, 60)
	is(t, "create exp", create(exp), nil)
	now += 61
	_, _, err = b.OpenRequestLink(ctx, exp.Link.ID, access, "")
	is(t, "expired", err, sync.ErrNotFound)
	is(t, "another request", create(mk(1, 60)), nil)
	now += 3600
	late := mk(1, 60)
	now += 120
	is(t, "expired on creation", create(late), sync.ErrInvalid)

	lock := mk(1, 3600)
	is(t, "create lock", create(lock), nil)
	for range memserver.MaxRequestLinkFailure {
		_, _, err := b.OpenRequestLink(ctx, lock.Link.ID, make([]byte, 32), "")
		is(t, "wrong access", err, sync.ErrForbidden)
	}
	la, le, lc := submit(lock)
	is(t, "locked", b.SubmitRequestLink(ctx, lock.Link.ID, la, "", le, lc), sync.ErrNotFound)

	rev := mk(1, 3600)
	is(t, "create rev", create(rev), nil)
	is(t, "revoke", a.RevokeRequestLink(ctx, rev.Link.ID), nil)
	list, _ = a.ListRequestLinks(ctx)
	states := map[string]int{}
	for _, l := range list {
		states[l.State]++
	}
	if states["used"] != 1 || states["expired"] != 2 || states["locked"] != 1 || states["revoked"] != 1 {
		t.Fatalf("states %v", states)
	}
	clone := s.Clone()
	if got, _ := clone.Session(logs.ID{1}).ListRequestLinks(ctx); len(got) != 5 {
		t.Fatalf("clone has %d requests", len(got))
	}
	// Retention: 30 days after the end the rows go.
	now += 31 * 24 * 3600
	if got, _ := a.ListRequestLinks(ctx); len(got) != 0 {
		t.Fatalf("after retention: %+v", got)
	}
	for range memserver.MaxOpenRequestLinks {
		if err := create(mk(1, 3600)); err != nil {
			t.Fatal(err)
		}
	}
	is(t, "too many open", create(mk(1, 3600)), sync.ErrRateLimited)
}
