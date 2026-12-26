package client_test

import (
	"context"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/api/gen/symbolon/v1/symbolonv1connect"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// fakeEmergency serves EmergencyService over memserver.
type fakeEmergency struct{ f *fake }

var _ symbolonv1connect.EmergencyServiceHandler = fakeEmergency{}

func (s fakeEmergency) CreateEmergencySetup(ctx context.Context, req *symbolonv1.CreateEmergencySetupRequest) (*symbolonv1.CreateEmergencySetupResponse, error) {
	m, err := s.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	setup := sync.EmergencySetup{Authority: id(req.GetAuthorityId()), Threshold: uint64(req.GetThreshold()),
		Wait: req.GetWaitSeconds()}
	for _, sh := range req.GetShares() {
		setup.Shares = append(setup.Shares, sync.EmergencyShareUpload{Trustee: id(sh.GetTrusteeAccount()),
			Index: uint64(sh.GetIndex()), Envelope: sh.GetEnvelope()})
	}
	return &symbolonv1.CreateEmergencySetupResponse{}, codeOf(m.CreateEmergencySetup(ctx, setup))
}

func (s fakeEmergency) DeleteEmergencySetup(ctx context.Context, req *symbolonv1.DeleteEmergencySetupRequest) (*symbolonv1.DeleteEmergencySetupResponse, error) {
	m, err := s.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	return &symbolonv1.DeleteEmergencySetupResponse{}, codeOf(m.DeleteEmergencySetup(ctx, id(req.GetAuthorityId())))
}

func (s fakeEmergency) ListEmergencyShares(ctx context.Context, req *symbolonv1.ListEmergencySharesRequest) (*symbolonv1.ListEmergencySharesResponse, error) {
	m, err := s.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	var owner logs.ID
	copy(owner[:], req.GetOwnerAccount())
	list, _ := m.ListEmergencyShares(ctx, owner)
	res := &symbolonv1.ListEmergencySharesResponse{}
	for _, sh := range list.Shares {
		res.Shares = append(res.Shares, &symbolonv1.EmergencyShare{OwnerAccount: sh.Owner[:], AuthorityId: sh.Authority[:],
			Index: uint32(sh.Index), Envelope: sh.Envelope, Threshold: uint32(sh.Threshold), WaitSeconds: sh.Wait})
	}
	return res, nil
}

func (s fakeEmergency) CreateEmergencyRequest(ctx context.Context, req *symbolonv1.CreateEmergencyRequestRequest) (*symbolonv1.CreateEmergencyRequestResponse, error) {
	m, err := s.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	at, err := m.CreateEmergencyRequest(ctx, id(req.GetRequestId()), id(req.GetOwnerAccount()),
		id(req.GetAuthorityId()), req.GetRequest())
	if err != nil {
		return nil, codeOf(err)
	}
	return &symbolonv1.CreateEmergencyRequestResponse{
		CreatedAt: timestamppb.New(time.Unix(int64(at), 0))}, nil
}

func (s fakeEmergency) ListEmergencyRequests(ctx context.Context, req *symbolonv1.ListEmergencyRequestsRequest) (*symbolonv1.ListEmergencyRequestsResponse, error) {
	m, err := s.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	list, _ := m.ListEmergencyRequests(ctx)
	res := &symbolonv1.ListEmergencyRequestsResponse{}
	for _, r := range list.Requests {
		own := r.Owner == m.Account()
		if req.GetScope() == symbolonv1.EmergencyScope_EMERGENCY_SCOPE_OWN && !own {
			continue
		}
		if req.GetScope() == symbolonv1.EmergencyScope_EMERGENCY_SCOPE_TRUSTEE && own {
			continue
		}
		res.Requests = append(res.Requests, &symbolonv1.EmergencyRequest{RequestId: r.ID[:], OwnerAccount: r.Owner[:],
			AuthorityId: r.Authority[:], RequesterAccount: r.Requester[:], Request: r.Request,
			CreatedAt: timestamppb.New(time.Unix(int64(r.Created), 0)), Vetoed: r.Vetoed, WaitSeconds: r.Wait})
	}
	return res, nil
}

func (s fakeEmergency) VetoEmergencyRequest(ctx context.Context, req *symbolonv1.VetoEmergencyRequestRequest) (*symbolonv1.VetoEmergencyRequestResponse, error) {
	m, err := s.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	return &symbolonv1.VetoEmergencyRequestResponse{}, codeOf(m.VetoEmergencyRequest(ctx, id(req.GetRequestId())))
}

func (s fakeEmergency) PutEmergencyRelease(ctx context.Context, req *symbolonv1.PutEmergencyReleaseRequest) (*symbolonv1.PutEmergencyReleaseResponse, error) {
	m, err := s.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	return &symbolonv1.PutEmergencyReleaseResponse{}, codeOf(m.PutEmergencyRelease(ctx, id(req.GetRequestId()), req.GetEnvelope()))
}

func (s fakeEmergency) ListEmergencyReleases(ctx context.Context, req *symbolonv1.ListEmergencyReleasesRequest) (*symbolonv1.ListEmergencyReleasesResponse, error) {
	m, err := s.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	list, err := m.ListEmergencyReleases(ctx, id(req.GetRequestId()))
	if err != nil {
		return nil, codeOf(err)
	}
	res := &symbolonv1.ListEmergencyReleasesResponse{}
	for _, r := range list {
		res.Releases = append(res.Releases, &symbolonv1.EmergencyRelease{TrusteeAccount: r.Trustee[:],
			Index: uint32(r.Index), Envelope: r.Envelope})
	}
	return res, nil
}
