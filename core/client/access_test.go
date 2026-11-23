package client_test

import (
	"testing"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// TestAccess: the AccessService calls of the transport against the honest fake (spec/15 §4), and malformed or
// refused answers.
func TestAccess(t *testing.T) {
	f := newFake(t)
	c := f.client()
	a := create(t, f, c, "alice")
	org, vault, r := logs.NewID(), logs.NewID(), logs.NewID()
	ok(t, a.s.CreateOrg(ctx, org))
	ok(t, a.s.CreateVault(ctx, vault))
	ok(t, a.s.PutAccessRequest(ctx, vault, r, []byte{1}, 1<<62))
	is(t, "request twice", a.s.PutAccessRequest(ctx, vault, r, []byte{1}, 1<<62), sync.ErrConflict)
	is(t, "unknown vault", a.s.PutAccessRequest(ctx, logs.NewID(), r, []byte{1}, 1<<62), sync.ErrForbidden)
	list, err := a.s.ListAccessRequests(ctx, vault)
	ok(t, err)
	if len(list) != 1 || list[0].ID != r || list[0].Vault != vault || list[0].Requester != a.id || list[0].Request[0] != 1 {
		t.Fatalf("listed %+v", list)
	}
	own, err := a.s.ListOwnAccessRequests(ctx)
	ok(t, err)
	if len(own) != 1 || own[0].ID != r {
		t.Fatalf("own %+v", own)
	}
	_, err = a.s.ListAccessRequests(ctx, logs.NewID())
	is(t, "unknown vault listed", err, sync.ErrForbidden)
	ok(t, a.s.DeleteAccessRequest(ctx, vault, r))
	is(t, "deleted", a.s.DeleteAccessRequest(ctx, vault, r), sync.ErrNotFound)

	long := make([]*symbolonv1.AccessRequest, 33)
	for i := range long {
		long[i] = &symbolonv1.AccessRequest{RequestId: make([]byte, 16), VaultId: make([]byte, 16),
			RequesterId: make([]byte, 16)}
	}
	good := func() *symbolonv1.AccessRequest {
		return &symbolonv1.AccessRequest{RequestId: make([]byte, 16), VaultId: make([]byte, 16), RequesterId: make([]byte, 16)}
	}
	for _, tc := range []struct {
		name string
		list []*symbolonv1.AccessRequest
	}{
		{"too many", long},
		{"request id short", func() []*symbolonv1.AccessRequest {
			g := good()
			g.RequestId = []byte{1}
			return []*symbolonv1.AccessRequest{g}
		}()},
		{"vault id short", func() []*symbolonv1.AccessRequest {
			g := good()
			g.VaultId = []byte{1}
			return []*symbolonv1.AccessRequest{g}
		}()},
		{"requester id short", func() []*symbolonv1.AccessRequest {
			g := good()
			g.RequesterId = []byte{1}
			return []*symbolonv1.AccessRequest{g}
		}()},
	} {
		f.hook("/symbolon.v1.AccessService/ListAccessRequests", func(connect.AnyRequest) (connect.AnyResponse, error) {
			return connect.NewResponse(&symbolonv1.ListAccessRequestsResponse{Requests: tc.list}), nil
		})
		_, err := a.s.ListAccessRequests(ctx, vault)
		is(t, tc.name, err, client.ErrProtocol)
		f.hook("/symbolon.v1.AccessService/ListOwnAccessRequests", func(connect.AnyRequest) (connect.AnyResponse, error) {
			return connect.NewResponse(&symbolonv1.ListOwnAccessRequestsResponse{Requests: tc.list}), nil
		})
		_, err = a.s.ListOwnAccessRequests(ctx)
		is(t, tc.name+" (own)", err, client.ErrProtocol)
	}
	f.hook("/symbolon.v1.AccessService/ListAccessRequests", nil)
	f.hook("/symbolon.v1.AccessService/ListOwnAccessRequests", func(connect.AnyRequest) (connect.AnyResponse, error) {
		return nil, connect.NewError(connect.CodePermissionDenied, nil)
	})
	_, err = a.s.ListOwnAccessRequests(ctx)
	is(t, "own refused", err, sync.ErrForbidden)
	f.hook("/symbolon.v1.AccessService/ListOwnAccessRequests", nil)
}
