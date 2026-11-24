package client_test

import (
	"bytes"
	"testing"
	"time"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/requestlink"
	"github.com/WayneNani/symbolon/core/sync"
)

func newRequest(t *testing.T, max uint64) *requestlink.Request {
	t.Helper()
	now := uint64(time.Now().Unix())
	r, err := requestlink.Create(requestlink.Options{Purpose: "p", Fields: []requestlink.Field{{Name: "n"}}, Created: now,
		Expires: now + 3600, MaxSubmissions: max}, requestlink.Owner{AK: crypto.Secret(bytes.Repeat([]byte{1}, 32))})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// TestRequestLinks: create, list (several pages), open and submit anonymously, read the inbox, delete a
// submission, revoke (spec/18 §7).
func TestRequestLinks(t *testing.T) {
	f := newFake(t)
	c := f.client()
	a := create(t, f, c, "alice")
	reqs := []*requestlink.Request{newRequest(t, 1), newRequest(t, 2), newRequest(t, 1)}
	for _, r := range reqs {
		ok(t, a.s.CreateRequestLink(ctx, r.Link.ID, r.Terms, r.Blob, r.Verifier[:], r.State, nil))
	}
	is(t, "same id again", a.s.CreateRequestLink(ctx, reqs[0].Link.ID, reqs[0].Terms, reqs[0].Blob, reqs[0].Verifier[:],
		reqs[0].State, nil), sync.ErrConflict)
	list, err := a.s.ListRequestLinks(ctx)
	ok(t, err)
	if len(list) != 3 || list[0].State != "active" || list[0].Expires.IsZero() {
		t.Fatalf("list %+v", list)
	}

	r := reqs[1]
	sub, err := requestlink.NewSubmitter(r.Link, "")
	ok(t, err)
	anon := c.Anonymous()
	terms, blob, err := anon.OpenRequestLink(ctx, r.Link.ID, sub.Access(), "")
	ok(t, err)
	_, _, err = sub.Open(terms, blob)
	ok(t, err)
	enc, ct, err := sub.Seal([]string{"v"})
	ok(t, err)
	ok(t, anon.SubmitRequestLink(ctx, r.Link.ID, sub.Access(), "", enc, ct))
	_, _, err = anon.OpenRequestLink(ctx, r.Link.ID, make([]byte, 32), "")
	is(t, "wrong access secret", err, sync.ErrForbidden)
	is(t, "wrong access secret on submit", anon.SubmitRequestLink(ctx, r.Link.ID, make([]byte, 32), "", enc, ct), sync.ErrForbidden)

	state, subs, err := a.s.RequestInbox(ctx, r.Link.ID)
	ok(t, err)
	if !bytes.Equal(state, r.State) || len(subs) != 1 || subs[0].Seq != 1 || !bytes.Equal(subs[0].Ct, ct) ||
		subs[0].Received.IsZero() {
		t.Fatalf("inbox %+v", subs)
	}
	ok(t, a.s.DeleteRequestSubmission(ctx, r.Link.ID, 1))
	is(t, "delete again", a.s.DeleteRequestSubmission(ctx, r.Link.ID, 1), sync.ErrNotFound)
	ok(t, a.s.RevokeRequestLink(ctx, r.Link.ID))
	_, _, err = anon.OpenRequestLink(ctx, r.Link.ID, sub.Access(), "")
	is(t, "revoked", err, sync.ErrNotFound)
	b := create(t, f, c, "bob")
	is(t, "bob revokes", b.s.RevokeRequestLink(ctx, reqs[0].Link.ID), sync.ErrNotFound)
	_, _, err = b.s.RequestInbox(ctx, reqs[0].Link.ID)
	is(t, "bob's inbox", err, sync.ErrNotFound)
	list, err = a.s.ListRequestLinks(ctx)
	ok(t, err)
	for _, l := range list {
		if l.ID == r.Link.ID && (l.State != "revoked" || l.Submissions != 1 || l.Pending != 0 || l.Failed != 2 || l.MaxSubmissions != 2) {
			t.Fatalf("revoked request %+v", l)
		}
	}
}

// TestRequestLinksMaliciousResponses: malformed lists are refused, unknown states are reported as "unknown", server
// refusals pass through.
func TestRequestLinksMaliciousResponses(t *testing.T) {
	f := newFake(t)
	c := f.client()
	a := create(t, f, c, "alice")
	const list = "/symbolon.v1.RequestLinkService/ListRequestLinks"
	for name, tc := range map[string]struct {
		res  *symbolonv1.ListRequestLinksResponse
		want error
	}{
		"id short":         {&symbolonv1.ListRequestLinksResponse{Links: []*symbolonv1.RequestLink{{Id: []byte{1}}}}, client.ErrProtocol},
		"empty page, more": {&symbolonv1.ListRequestLinksResponse{HasMore: true}, client.ErrProtocol},
		"page goes back": {&symbolonv1.ListRequestLinksResponse{Links: []*symbolonv1.RequestLink{{Id: make([]byte, 16)}},
			HasMore: true}, client.ErrProtocol},
	} {
		f.hook(list, func(connect.AnyRequest) (connect.AnyResponse, error) { return anyResponse(tc.res), nil })
		is(t, name, second(a.s.ListRequestLinks(ctx)), tc.want)
		f.hook(list, nil)
	}
	f.hook(list, func(connect.AnyRequest) (connect.AnyResponse, error) {
		return anyResponse(&symbolonv1.ListRequestLinksResponse{Links: []*symbolonv1.RequestLink{{Id: make([]byte, 16), State: 99}}}), nil
	})
	got, err := a.s.ListRequestLinks(ctx)
	ok(t, err)
	if len(got) != 1 || got[0].State != "unknown" {
		t.Fatalf("unknown state: %+v", got)
	}
	f.hook(list, nil)
	r := newRequest(t, 1)
	for name, err := range map[string]error{
		"create": second(f.refuse("/symbolon.v1.RequestLinkService/CreateRequestLink", func() (any, error) {
			return nil, a.s.CreateRequestLink(ctx, r.Link.ID, r.Terms, r.Blob, r.Verifier[:], r.State, nil)
		})),
		"list": second(f.refuse(list, func() (any, error) { return a.s.ListRequestLinks(ctx) })),
		"inbox": second(f.refuse("/symbolon.v1.RequestLinkService/GetRequestInbox", func() (any, error) {
			_, _, err := a.s.RequestInbox(ctx, r.Link.ID)
			return nil, err
		})),
		"open": second(f.refuse("/symbolon.v1.RequestLinkService/OpenRequestLink", func() (any, error) {
			_, _, err := a.s.OpenRequestLink(ctx, r.Link.ID, make([]byte, 32), "")
			return nil, err
		})),
	} {
		is(t, name, err, sync.ErrForbidden)
	}
}
