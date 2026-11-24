package client_test

import (
	"testing"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// TestEmergencyTransport: every EmergencyService call carries its bytes both ways; the server's rules come from
// memserver (spec/12 §8); malformed ids from the server are protocol errors.
func TestEmergencyTransport(t *testing.T) {
	f := newFake(t)
	c := f.client()
	owner, a, b := create(t, f, c, "owner"), create(t, f, c, "alice"), create(t, f, c, "bob")
	auth := logs.NewID()
	setup := sync.EmergencySetup{Authority: auth, Threshold: 2, Wait: logs.MinEmergencyWait, Shares: []sync.EmergencyShareUpload{
		{Trustee: a.id, Index: 1, Envelope: []byte("sa")}, {Trustee: b.id, Index: 2, Envelope: []byte("sb")}}}
	ok(t, owner.s.CreateEmergencySetup(ctx, setup))
	is(t, "setup again", owner.s.CreateEmergencySetup(ctx, setup), sync.ErrConflict)
	sh, err := b.s.ListEmergencyShares(ctx)
	ok(t, err)
	if len(sh) != 1 || sh[0].Owner != owner.id || sh[0].Authority != auth || sh[0].Index != 2 ||
		string(sh[0].Envelope) != "sb" || sh[0].Threshold != 2 || sh[0].Wait != logs.MinEmergencyWait {
		t.Fatalf("shares %+v", sh)
	}
	rid := logs.NewID()
	at, err := a.s.CreateEmergencyRequest(ctx, rid, owner.id, auth, []byte("req"))
	ok(t, err)
	if at == 0 {
		t.Fatal("no server time")
	}
	_, err = owner.s.CreateEmergencyRequest(ctx, logs.NewID(), owner.id, auth, []byte("req"))
	is(t, "owner requests", err, sync.ErrNotFound)
	rs, err := owner.s.ListEmergencyRequests(ctx)
	ok(t, err)
	if len(rs) != 1 || rs[0].ID != rid || rs[0].Requester != a.id || rs[0].Owner != owner.id || rs[0].Authority != auth ||
		string(rs[0].Request) != "req" || rs[0].Vetoed || rs[0].Wait != logs.MinEmergencyWait || rs[0].Created != at {
		t.Fatalf("requests %+v", rs)
	}
	is(t, "early", b.s.PutEmergencyRelease(ctx, rid, []byte("rel")), sync.ErrInvalid)
	f.mem.SetEmergencyCreated(rid, at-logs.MinEmergencyWait) // the waiting period is over, the request not expired
	ok(t, b.s.PutEmergencyRelease(ctx, rid, []byte("rel")))
	rel, err := a.s.ListEmergencyReleases(ctx, rid)
	ok(t, err)
	if len(rel) != 1 || rel[0].Trustee != b.id || rel[0].Index != 2 || string(rel[0].Envelope) != "rel" {
		t.Fatalf("releases %+v", rel)
	}
	_, err = b.s.ListEmergencyReleases(ctx, rid)
	is(t, "releases of another's request", err, sync.ErrNotFound)
	ok(t, owner.s.VetoEmergencyRequest(ctx, rid))
	rs, _ = a.s.ListEmergencyRequests(ctx)
	if !rs[0].Vetoed {
		t.Fatal("veto not listed")
	}
	is(t, "veto by a trustee", b.s.VetoEmergencyRequest(ctx, rid), sync.ErrNotFound)
	ok(t, owner.s.DeleteEmergencySetup(ctx, auth))
	is(t, "delete again", owner.s.DeleteEmergencySetup(ctx, auth), sync.ErrNotFound)
	if n := memserver.MaxOpenEmergencyRequests; n != 2 {
		t.Fatal(n)
	}

	// malformed ids and failures from the server
	bad := []byte{1}
	f.hook("/symbolon.v1.EmergencyService/ListEmergencyShares", func(connect.AnyRequest) (connect.AnyResponse, error) {
		return connect.NewResponse(&symbolonv1.ListEmergencySharesResponse{Shares: []*symbolonv1.EmergencyShare{{OwnerAccount: bad}}}), nil
	})
	_, err = a.s.ListEmergencyShares(ctx)
	is(t, "share owner", err, client.ErrProtocol)
	f.hook("/symbolon.v1.EmergencyService/ListEmergencyShares", func(connect.AnyRequest) (connect.AnyResponse, error) {
		return connect.NewResponse(&symbolonv1.ListEmergencySharesResponse{Shares: []*symbolonv1.EmergencyShare{
			{OwnerAccount: owner.id[:], AuthorityId: bad}}}), nil
	})
	_, err = a.s.ListEmergencyShares(ctx)
	is(t, "share authority", err, client.ErrProtocol)
	for i := range 4 {
		ids := [][]byte{rid[:], rid[:], rid[:], rid[:]}
		ids[i] = bad
		f.hook("/symbolon.v1.EmergencyService/ListEmergencyRequests", func(connect.AnyRequest) (connect.AnyResponse, error) {
			return connect.NewResponse(&symbolonv1.ListEmergencyRequestsResponse{Requests: []*symbolonv1.EmergencyRequest{
				{RequestId: ids[0], OwnerAccount: ids[1], AuthorityId: ids[2], RequesterAccount: ids[3]}}}), nil
		})
		_, err = a.s.ListEmergencyRequests(ctx)
		is(t, "request ids", err, client.ErrProtocol)
	}
	f.hook("/symbolon.v1.EmergencyService/ListEmergencyReleases", func(connect.AnyRequest) (connect.AnyResponse, error) {
		return connect.NewResponse(&symbolonv1.ListEmergencyReleasesResponse{Releases: []*symbolonv1.EmergencyRelease{{TrusteeAccount: bad}}}), nil
	})
	_, err = a.s.ListEmergencyReleases(ctx, rid)
	is(t, "release trustee", err, client.ErrProtocol)
	refuse := func(connect.AnyRequest) (connect.AnyResponse, error) {
		return nil, connect.NewError(connect.CodePermissionDenied, nil)
	}
	for _, p := range []string{"ListEmergencyShares", "ListEmergencyRequests", "ListEmergencyReleases", "CreateEmergencyRequest"} {
		f.hook("/symbolon.v1.EmergencyService/"+p, refuse)
	}
	_, err = a.s.ListEmergencyShares(ctx)
	is(t, "shares refused", err, sync.ErrForbidden)
	_, err = a.s.ListEmergencyRequests(ctx)
	is(t, "requests refused", err, sync.ErrForbidden)
	_, err = a.s.ListEmergencyReleases(ctx, rid)
	is(t, "releases refused", err, sync.ErrForbidden)
	_, err = a.s.CreateEmergencyRequest(ctx, rid, owner.id, auth, []byte("r"))
	is(t, "request refused", err, sync.ErrForbidden)
	f.hook("/symbolon.v1.EmergencyService/ListEmergencyRequests", func(connect.AnyRequest) (connect.AnyResponse, error) {
		return connect.NewResponse(&symbolonv1.ListEmergencyRequestsResponse{Requests: []*symbolonv1.EmergencyRequest{
			{RequestId: rid[:], OwnerAccount: rid[:], AuthorityId: rid[:], RequesterAccount: rid[:],
				CreatedAt: &timestamppb.Timestamp{Seconds: -100}}}}), nil
	})
	rs, err = a.s.ListEmergencyRequests(ctx) // a time before 1970 reads as 0
	ok(t, err)
	if rs[0].Created != 0 {
		t.Fatalf("created %d", rs[0].Created)
	}
}
