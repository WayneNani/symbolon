package client_test

import (
	"bytes"
	"encoding/binary"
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
	v := logs.NewID() // a common vault connects them (EA-33)
	ok(t, owner.s.CreateVault(ctx, v))
	f.mem.SetRole(v, a.id, memserver.RoleRead)
	f.mem.SetRole(v, b.id, memserver.RoleRead)
	auth := logs.NewID()
	setup := sync.EmergencySetup{Authority: auth, Threshold: 2, Wait: logs.MinEmergencyWait, Shares: []sync.EmergencyShareUpload{
		{Trustee: a.id, Index: 1, Envelope: []byte("sa")}, {Trustee: b.id, Index: 2, Envelope: []byte("sb")}}}
	ok(t, owner.s.CreateEmergencySetup(ctx, setup))
	is(t, "setup again", owner.s.CreateEmergencySetup(ctx, setup), sync.ErrConflict)
	sh, err := b.s.ListEmergencyShares(ctx, logs.ID{})
	ok(t, err)
	if len(sh.Shares) != 1 || sh.Shares[0].Owner != owner.id || sh.Shares[0].Authority != auth || sh.Shares[0].Index != 2 ||
		string(sh.Shares[0].Envelope) != "sb" || sh.Shares[0].Threshold != 2 || sh.Shares[0].Wait != logs.MinEmergencyWait {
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
	if len(rs.Requests) != 1 || rs.Requests[0].ID != rid || rs.Requests[0].Requester != a.id || rs.Requests[0].Owner != owner.id || rs.Requests[0].Authority != auth ||
		string(rs.Requests[0].Request) != "req" || rs.Requests[0].Vetoed || rs.Requests[0].Wait != logs.MinEmergencyWait || rs.Requests[0].Created != at {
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
	if !rs.Requests[0].Vetoed {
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
	_, err = a.s.ListEmergencyShares(ctx, logs.ID{})
	is(t, "share owner", err, client.ErrProtocol)
	f.hook("/symbolon.v1.EmergencyService/ListEmergencyShares", func(connect.AnyRequest) (connect.AnyResponse, error) {
		return connect.NewResponse(&symbolonv1.ListEmergencySharesResponse{Shares: []*symbolonv1.EmergencyShare{
			{OwnerAccount: owner.id[:], AuthorityId: bad}}}), nil
	})
	_, err = a.s.ListEmergencyShares(ctx, logs.ID{})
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
	_, err = a.s.ListEmergencyShares(ctx, logs.ID{})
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
	if rs.Requests[0].Created != 0 {
		t.Fatalf("created %d", rs.Requests[0].Created)
	}
}

// emergencyPages answers a listing with fixed pages and records the requests.
func emergencyPages(f *fake, procedure string, page func(n int, r any) connect.AnyResponse) *int {
	n := 0
	f.hook("/symbolon.v1.EmergencyService/"+procedure, func(r connect.AnyRequest) (connect.AnyResponse, error) {
		n++
		return page(n, r.Any()), nil
	})
	return &n
}

// TestEmergencyPages (12 EA-32): both scopes of the requests and the shares are read page by page; an endless listing
// is cut and marked for its kind; pages that do not advance are refused; the one list of a server from before the
// scopes is taken once and marked when it is full.
func TestEmergencyPages(t *testing.T) {
	f := newFake(t)
	me := create(t, f, f.client(), "alice")
	other := logs.NewID()
	idAt := func(n int) []byte {
		id := make([]byte, 16)
		binary.BigEndian.PutUint32(id, uint32(n))
		return id
	}
	entry := func(n int, owner logs.ID) *symbolonv1.EmergencyRequest {
		return &symbolonv1.EmergencyRequest{RequestId: idAt(n), OwnerAccount: owner[:], AuthorityId: other[:], RequesterAccount: other[:]}
	}
	own := symbolonv1.EmergencyScope_EMERGENCY_SCOPE_OWN
	type answer = symbolonv1.ListEmergencyRequestsResponse
	requests := func(page func(own bool, after []byte) *answer) *int {
		return emergencyPages(f, "ListEmergencyRequests", func(_ int, r any) connect.AnyResponse {
			q := r.(*symbolonv1.ListEmergencyRequestsRequest)
			return connect.NewResponse(page(q.GetScope() == own, q.GetAfterRequestId()))
		})
	}
	next := func(after []byte) int {
		if len(after) == 0 {
			return 1
		}
		return int(binary.BigEndian.Uint32(after)) + 1
	}
	list := func(what string, n int, ownCut, cut bool) {
		t.Helper()
		l, err := me.s.ListEmergencyRequests(ctx)
		ok(t, err)
		if len(l.Requests) != n || l.OwnTruncated != ownCut || l.Truncated != cut {
			t.Errorf("%s: %d requests, cut %v %v; want %d %v %v", what, len(l.Requests), l.OwnTruncated, l.Truncated, n, ownCut, cut)
		}
	}

	requests(func(isOwn bool, after []byte) *answer { // two pages of each
		owner := other
		if isOwn {
			owner = me.id
		}
		n := next(after)
		return &answer{Requests: []*symbolonv1.EmergencyRequest{entry(n, owner)}, HasMore: n < 2}
	})
	list("two pages of each kind", 4, false, false)
	calls := requests(func(isOwn bool, after []byte) *answer {
		if isOwn {
			return &answer{Requests: []*symbolonv1.EmergencyRequest{entry(1, me.id)}}
		}
		return &answer{Requests: []*symbolonv1.EmergencyRequest{entry(next(after), other)}, HasMore: true}
	})
	list("endless requests as a trustee", 17, false, true)
	if *calls != 17 {
		t.Errorf("%d calls", *calls)
	}
	requests(func(isOwn bool, after []byte) *answer {
		if !isOwn {
			return &answer{}
		}
		return &answer{Requests: []*symbolonv1.EmergencyRequest{entry(next(after), me.id)}, HasMore: true}
	})
	list("endless own requests", 16, true, false)

	legacy := func(n int, owner logs.ID) func(bool, []byte) *answer {
		return func(bool, []byte) *answer {
			a := &answer{Requests: []*symbolonv1.EmergencyRequest{entry(1, me.id)}}
			for i := 1; i < n; i++ {
				a.Requests = append(a.Requests, entry(i+1, owner))
			}
			return a
		}
	}
	requests(legacy(3, other))
	list("older server", 3, false, false)
	requests(legacy(256, other))
	list("older server, full list", 256, true, true)
	requests(legacy(2, me.id))
	list("older server, own requests only", 2, false, false)

	requests(func(bool, []byte) *answer { return &answer{HasMore: true} })
	_, err := me.s.ListEmergencyRequests(ctx)
	is(t, "an empty page with more", err, client.ErrProtocol)
	requests(func(bool, []byte) *answer {
		return &answer{Requests: []*symbolonv1.EmergencyRequest{entry(1, me.id)}, HasMore: true}
	})
	_, err = me.s.ListEmergencyRequests(ctx)
	is(t, "the same page again", err, client.ErrProtocol)
	f.hook("/symbolon.v1.EmergencyService/ListEmergencyRequests", func(r connect.AnyRequest) (connect.AnyResponse, error) {
		if r.Any().(*symbolonv1.ListEmergencyRequestsRequest).GetScope() == own {
			return connect.NewResponse(&answer{}), nil
		}
		return nil, connect.NewError(connect.CodePermissionDenied, nil)
	})
	_, err = me.s.ListEmergencyRequests(ctx)
	is(t, "second listing refused", err, sync.ErrForbidden)

	// Shares.
	share := func(n int) *symbolonv1.EmergencyShare {
		return &symbolonv1.EmergencyShare{OwnerAccount: other[:], AuthorityId: idAt(n)}
	}
	shares := func(page func(n int) *symbolonv1.ListEmergencySharesResponse) *int {
		return emergencyPages(f, "ListEmergencyShares", func(n int, r any) connect.AnyResponse {
			q := r.(*symbolonv1.ListEmergencySharesRequest)
			if n > 1 && (!bytes.Equal(q.GetAfterOwnerAccount(), other[:]) || !bytes.Equal(q.GetAfterAuthorityId(), idAt(n-1))) {
				t.Errorf("cursor of page %d: %v", n, q)
			}
			if !bytes.Equal(q.GetOwnerAccount(), other[:]) {
				t.Errorf("owner %x", q.GetOwnerAccount())
			}
			return connect.NewResponse(page(n))
		})
	}
	shares(func(n int) *symbolonv1.ListEmergencySharesResponse {
		return &symbolonv1.ListEmergencySharesResponse{Shares: []*symbolonv1.EmergencyShare{share(n)}, HasMore: n < 3}
	})
	l, err := me.s.ListEmergencyShares(ctx, other)
	ok(t, err)
	if len(l.Shares) != 3 || l.Truncated || !bytes.Equal(l.Shares[2].Authority[:], idAt(3)) {
		t.Errorf("shares %+v", l)
	}
	shares(func(n int) *symbolonv1.ListEmergencySharesResponse {
		return &symbolonv1.ListEmergencySharesResponse{Shares: []*symbolonv1.EmergencyShare{share(n)}, HasMore: true}
	})
	l, err = me.s.ListEmergencyShares(ctx, other)
	ok(t, err)
	if len(l.Shares) != 16 || !l.Truncated {
		t.Errorf("endless shares: %d, truncated %v", len(l.Shares), l.Truncated)
	}
	shares(func(int) *symbolonv1.ListEmergencySharesResponse {
		return &symbolonv1.ListEmergencySharesResponse{Shares: []*symbolonv1.EmergencyShare{share(1)}, HasMore: true}
	})
	_, err = me.s.ListEmergencyShares(ctx, other)
	is(t, "the same shares again", err, client.ErrProtocol)
}
