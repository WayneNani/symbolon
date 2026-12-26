package client_test

import (
	"context"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/api/gen/symbolon/v1/symbolonv1connect"
	"github.com/WayneNani/symbolon/core/sync"
)

// fakeAccess serves AccessService over memserver.
type fakeAccess struct{ f *fake }

var _ symbolonv1connect.AccessServiceHandler = fakeAccess{}

func (a fakeAccess) PutAccessRequest(ctx context.Context, msg *symbolonv1.PutAccessRequestRequest) (*symbolonv1.PutAccessRequestResponse, error) {
	m, err := a.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	if err := m.PutAccessRequest(ctx, id(msg.GetVaultId()), id(msg.GetRequestId()), msg.GetRequest(),
		uint64(msg.GetExpiresAt().AsTime().Unix())); err != nil {
		return nil, codeOf(err)
	}
	return &symbolonv1.PutAccessRequestResponse{}, nil
}

func accessMessages(list []sync.AccessRecord) []*symbolonv1.AccessRequest {
	var out []*symbolonv1.AccessRequest
	for _, r := range list {
		out = append(out, &symbolonv1.AccessRequest{RequestId: r.ID[:], VaultId: r.Vault[:], RequesterId: r.Requester[:],
			Request: r.Request, CreatedAt: timestamppb.New(time.Unix(int64(r.Created), 0))})
	}
	return out
}

func (a fakeAccess) ListAccessRequests(ctx context.Context, req *symbolonv1.ListAccessRequestsRequest) (*symbolonv1.ListAccessRequestsResponse, error) {
	m, err := a.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	list, err := m.ListAccessRequests(ctx, id(req.GetVaultId()))
	if err != nil {
		return nil, codeOf(err)
	}
	return &symbolonv1.ListAccessRequestsResponse{Requests: accessMessages(list)}, nil
}

func (a fakeAccess) ListOwnAccessRequests(ctx context.Context, _ *symbolonv1.ListOwnAccessRequestsRequest) (*symbolonv1.ListOwnAccessRequestsResponse, error) {
	m, err := a.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	list, _ := m.ListOwnAccessRequests(ctx) // memserver never refuses its own listing
	return &symbolonv1.ListOwnAccessRequestsResponse{Requests: accessMessages(list)}, nil
}

func (a fakeAccess) DeleteAccessRequest(ctx context.Context, req *symbolonv1.DeleteAccessRequestRequest) (*symbolonv1.DeleteAccessRequestResponse, error) {
	m, err := a.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	return &symbolonv1.DeleteAccessRequestResponse{}, codeOf(m.DeleteAccessRequest(ctx, id(req.GetVaultId()), id(req.GetRequestId())))
}
