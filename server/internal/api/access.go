package api

import (
	"context"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/server/internal/store"
)

// accessServer implements AccessService (spec/15 §4 AR-8, migration 00015): opaque access and break-glass requests
// for the admins of a vault; the database enforces who may store, list and delete, and the limits.
type accessServer struct{ *server }

func (s accessServer) PutAccessRequest(ctx context.Context, req *connect.Request[symbolonv1.PutAccessRequestRequest]) (*connect.Response[symbolonv1.PutAccessRequestResponse], error) {
	id, err := identity(ctx)
	m := req.Msg
	if err == nil {
		err = s.st.PutAccessRequest(ctx, id, id16(m.GetVaultId()), id16(m.GetRequestId()), m.GetRequest(),
			m.GetExpiresAt().AsTime())
	}
	if err != nil {
		return nil, toConnect(ctx, alreadyExists(err))
	}
	return connect.NewResponse(&symbolonv1.PutAccessRequestResponse{}), nil
}

func (s accessServer) ListAccessRequests(ctx context.Context, req *connect.Request[symbolonv1.ListAccessRequestsRequest]) (*connect.Response[symbolonv1.ListAccessRequestsResponse], error) {
	id, err := identity(ctx)
	var list []store.AccessRequest
	if err == nil {
		list, err = s.st.ListAccessRequests(ctx, id, id16(req.Msg.GetVaultId()))
	}
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.ListAccessRequestsResponse{Requests: accessMessages(list)}), nil
}

func (s accessServer) ListOwnAccessRequests(ctx context.Context, _ *connect.Request[symbolonv1.ListOwnAccessRequestsRequest]) (*connect.Response[symbolonv1.ListOwnAccessRequestsResponse], error) {
	id, err := identity(ctx)
	var list []store.AccessRequest
	if err == nil {
		list, err = s.st.ListOwnAccessRequests(ctx, id)
	}
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.ListOwnAccessRequestsResponse{Requests: accessMessages(list)}), nil
}

func (s accessServer) DeleteAccessRequest(ctx context.Context, req *connect.Request[symbolonv1.DeleteAccessRequestRequest]) (*connect.Response[symbolonv1.DeleteAccessRequestResponse], error) {
	id, err := identity(ctx)
	m := req.Msg
	if err == nil {
		err = s.st.DeleteAccessRequest(ctx, id, id16(m.GetVaultId()), id16(m.GetRequestId()))
	}
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.DeleteAccessRequestResponse{}), nil
}

func accessMessages(list []store.AccessRequest) []*symbolonv1.AccessRequest {
	out := make([]*symbolonv1.AccessRequest, 0, len(list))
	for _, a := range list {
		out = append(out, &symbolonv1.AccessRequest{RequestId: a.ID[:], VaultId: a.Vault[:], RequesterId: a.Requester[:],
			Request: a.Payload, CreatedAt: ts(a.Created)})
	}
	return out
}
