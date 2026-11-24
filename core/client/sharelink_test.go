package client_test

import (
	"testing"
	"time"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/sharelink"
	"github.com/WayneNani/symbolon/core/sync"
)

func newShare(t *testing.T, views uint64) *sharelink.Share {
	t.Helper()
	now := uint64(time.Now().Unix())
	s, err := sharelink.Create(sharelink.Content{Title: "t", Fields: []sharelink.Field{{Name: "n", Value: "v"}}},
		sharelink.Options{Created: now, Expires: now + 3600, MaxViews: views})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestShareLinks: create, list (several pages), open anonymously and decrypt, revoke (spec/08 §5).
func TestShareLinks(t *testing.T) {
	f := newFake(t)
	c := f.client()
	a := create(t, f, c, "alice")
	shares := []*sharelink.Share{newShare(t, 1), newShare(t, 2), newShare(t, 1)}
	for _, s := range shares {
		ok(t, a.s.CreateShareLink(ctx, s.Link.ID, s.Meta, s.Blob, s.Verifier[:], nil))
	}
	is(t, "same id again", a.s.CreateShareLink(ctx, shares[0].Link.ID, shares[0].Meta, shares[0].Blob, shares[0].Verifier[:], nil),
		sync.ErrConflict)
	list, err := a.s.ListShareLinks(ctx)
	ok(t, err)
	if len(list) != 3 || list[0].State != "active" || list[0].Expires.IsZero() {
		t.Fatalf("list %+v", list)
	}

	o, err := sharelink.NewOpener(shares[1].Link, "")
	ok(t, err)
	anon := c.Anonymous()
	meta, blob, err := anon.OpenShareLink(ctx, shares[1].Link.ID, o.Access(), "")
	ok(t, err)
	content, _, err := o.Open(meta, blob)
	ok(t, err)
	if content.Fields[0].Value != "v" {
		t.Fatalf("content %+v", content)
	}
	_, _, err = anon.OpenShareLink(ctx, shares[1].Link.ID, make([]byte, 32), "")
	is(t, "wrong access secret", err, sync.ErrForbidden)

	ok(t, a.s.RevokeShareLink(ctx, shares[1].Link.ID))
	_, _, err = anon.OpenShareLink(ctx, shares[1].Link.ID, o.Access(), "")
	is(t, "revoked", err, sync.ErrNotFound)
	b := create(t, f, c, "bob")
	is(t, "bob revokes", b.s.RevokeShareLink(ctx, shares[0].Link.ID), sync.ErrNotFound)
	list, err = a.s.ListShareLinks(ctx)
	ok(t, err)
	for _, l := range list {
		if l.ID == shares[1].Link.ID && (l.State != "revoked" || len(l.Views) != 1 || l.Failed != 1 || l.MaxViews != 2) {
			t.Fatalf("revoked share %+v", l)
		}
	}
}

// TestShareLinksMaliciousResponses: malformed lists are refused, unknown states are reported as "unknown", server
// refusals pass through.
func TestShareLinksMaliciousResponses(t *testing.T) {
	f := newFake(t)
	c := f.client()
	a := create(t, f, c, "alice")
	const list = "/symbolon.v1.ShareLinkService/ListShareLinks"
	for name, tc := range map[string]struct {
		res  *symbolonv1.ListShareLinksResponse
		want error
	}{
		"id short":         {&symbolonv1.ListShareLinksResponse{Links: []*symbolonv1.ShareLink{{Id: []byte{1}}}}, client.ErrProtocol},
		"empty page, more": {&symbolonv1.ListShareLinksResponse{HasMore: true}, client.ErrProtocol},
		"page goes back": {&symbolonv1.ListShareLinksResponse{Links: []*symbolonv1.ShareLink{{Id: make([]byte, 16)}},
			HasMore: true}, client.ErrProtocol},
	} {
		f.hook(list, func(connect.AnyRequest) (connect.AnyResponse, error) { return anyResponse(tc.res), nil })
		is(t, name, second(a.s.ListShareLinks(ctx)), tc.want)
		f.hook(list, nil)
	}
	f.hook(list, func(connect.AnyRequest) (connect.AnyResponse, error) {
		return anyResponse(&symbolonv1.ListShareLinksResponse{Links: []*symbolonv1.ShareLink{{Id: make([]byte, 16), State: 99}}}), nil
	})
	got, err := a.s.ListShareLinks(ctx)
	ok(t, err)
	if len(got) != 1 || got[0].State != "unknown" {
		t.Fatalf("unknown state: %+v", got)
	}
	f.hook(list, nil)
	s := newShare(t, 1)
	for name, err := range map[string]error{
		"create": second(f.refuse("/symbolon.v1.ShareLinkService/CreateShareLink", func() (any, error) {
			return nil, a.s.CreateShareLink(ctx, s.Link.ID, s.Meta, s.Blob, s.Verifier[:], nil)
		})),
		"list": second(f.refuse(list, func() (any, error) { return a.s.ListShareLinks(ctx) })),
		"open": second(f.refuse("/symbolon.v1.ShareLinkService/OpenShareLink", func() (any, error) {
			_, _, err := a.s.OpenShareLink(ctx, s.Link.ID, make([]byte, 32), "")
			return nil, err
		})),
	} {
		is(t, name, err, sync.ErrForbidden)
	}
}
