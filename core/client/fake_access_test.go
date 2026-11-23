package client_test

import (
	"context"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/api/gen/symbolon/v1/symbolonv1connect"
	"github.com/WayneNani/symbolon/core/sync"
)

// fakeAccess serves AccessService over memserver.
type fakeAccess struct{ f *fake }

var _ symbolonv1connect.AccessServiceHandler = fakeAccess{}

func (a fakeAccess) PutAccessRequest(ctx context.Context, req *connect.Request[symbolonv1.PutAccessRequestRequest]) (*connect.Response[symbolonv1.PutAccessRequestResponse], error) {
	m, err := a.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	msg := req.Msg
	if err := m.PutAccessRequest(ctx, id(msg.GetVaultId()), id(msg.GetRequestId()), msg.GetRequest(),
		uint64(msg.GetExpiresAt().AsTime().Unix())); err != nil { //nolint:gosec // G115: test clock
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.PutAccessRequestResponse{}), nil
}

func accessMessages(list []sync.AccessRecord) []*symbolonv1.AccessRequest {
	var out []*symbolonv1.AccessRequest
	for _, r := range list {
		out = append(out, &symbolonv1.AccessRequest{RequestId: r.ID[:], VaultId: r.Vault[:], RequesterId: r.Requester[:],
			Request: r.Request, CreatedAt: timestamppb.New(time.Unix(int64(r.Created), 0))}) //nolint:gosec // G115: test clock
	}
	return out
}

func (a fakeAccess) ListAccessRequests(ctx context.Context, req *connect.Request[symbolonv1.ListAccessRequestsRequest]) (*connect.Response[symbolonv1.ListAccessRequestsResponse], error) {
	m, err := a.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	list, err := m.ListAccessRequests(ctx, id(req.Msg.GetVaultId()))
	if err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.ListAccessRequestsResponse{Requests: accessMessages(list)}), nil
}

func (a fakeAccess) ListOwnAccessRequests(ctx context.Context, _ *connect.Request[symbolonv1.ListOwnAccessRequestsRequest]) (*connect.Response[symbolonv1.ListOwnAccessRequestsResponse], error) {
	m, err := a.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	list, _ := m.ListOwnAccessRequests(ctx) // memserver never refuses its own listing
	return connect.NewResponse(&symbolonv1.ListOwnAccessRequestsResponse{Requests: accessMessages(list)}), nil
}

func (a fakeAccess) DeleteAccessRequest(ctx context.Context, req *connect.Request[symbolonv1.DeleteAccessRequestRequest]) (*connect.Response[symbolonv1.DeleteAccessRequestResponse], error) {
	m, err := a.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	if err := m.DeleteAccessRequest(ctx, id(req.Msg.GetVaultId()), id(req.Msg.GetRequestId())); err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.DeleteAccessRequestResponse{}), nil
}
