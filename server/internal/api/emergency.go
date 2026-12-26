package api

import (
	"context"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/server/internal/store"
)

// emergencyServer implements EmergencyService (spec/12 §8). Shares, requests and releases are opaque to the
// server; the rules it enforces (EA-27) live in the definer functions.
type emergencyServer struct{ *server }

func (s emergencyServer) CreateEmergencySetup(ctx context.Context, m *symbolonv1.CreateEmergencySetupRequest) (*symbolonv1.CreateEmergencySetupResponse, error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	n := store.NewEmergencySetup{Authority: id16(m.GetAuthorityId()), Threshold: int(m.GetThreshold()),
		Wait: int64Of(m.GetWaitSeconds())}
	for _, sh := range m.GetShares() {
		n.Shares = append(n.Shares, store.EmergencyShareUpload{Trustee: id16(sh.GetTrusteeAccount()),
			Index: int(sh.GetIndex()), Envelope: sh.GetEnvelope()})
	}
	return &symbolonv1.CreateEmergencySetupResponse{}, s.st.CreateEmergencySetup(ctx, id, n)
}

func (s emergencyServer) DeleteEmergencySetup(ctx context.Context, req *symbolonv1.DeleteEmergencySetupRequest) (*symbolonv1.DeleteEmergencySetupResponse, error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	return &symbolonv1.DeleteEmergencySetupResponse{}, s.st.DeleteEmergencySetup(ctx, id, id16(req.GetAuthorityId()))
}

func (s emergencyServer) ListEmergencyShares(ctx context.Context, m *symbolonv1.ListEmergencySharesRequest) (*symbolonv1.ListEmergencySharesResponse, error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	shares, more, err := s.st.ListEmergencyShares(ctx, id, store.EmergencySharesPage{Owner: id16(m.GetOwnerAccount()),
		AfterOwner: id16(m.GetAfterOwnerAccount()), AfterAuthority: id16(m.GetAfterAuthorityId()),
		Limit: pageSize(m.GetPageSize(), 256)})
	if err != nil {
		return nil, err
	}
	res := &symbolonv1.ListEmergencySharesResponse{HasMore: more}
	for _, sh := range shares {
		res.Shares = append(res.Shares, &symbolonv1.EmergencyShare{OwnerAccount: sh.Owner[:], AuthorityId: sh.Authority[:],
			Index: uint32(sh.Index), Envelope: sh.Envelope, Threshold: uint32(sh.Threshold), //nolint:gosec // G115: 1…16
			WaitSeconds: uint64Of(sh.Wait)})
	}
	return res, nil
}

func (s emergencyServer) CreateEmergencyRequest(ctx context.Context, m *symbolonv1.CreateEmergencyRequestRequest) (*symbolonv1.CreateEmergencyRequestResponse, error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	at, err := s.st.CreateEmergencyRequest(ctx, id, id16(m.GetRequestId()), id16(m.GetOwnerAccount()),
		id16(m.GetAuthorityId()), m.GetRequest())
	if err != nil {
		return nil, err
	}
	return &symbolonv1.CreateEmergencyRequestResponse{CreatedAt: ts(at)}, nil
}

// emergencyScopes maps the scopes of the API (validated: one of them is set).
var emergencyScopes = map[symbolonv1.EmergencyScope]store.EmergencyScope{
	symbolonv1.EmergencyScope_EMERGENCY_SCOPE_OWN:     store.EmergencyOwn,
	symbolonv1.EmergencyScope_EMERGENCY_SCOPE_TRUSTEE: store.EmergencyTrustee,
}

func (s emergencyServer) ListEmergencyRequests(ctx context.Context, m *symbolonv1.ListEmergencyRequestsRequest) (*symbolonv1.ListEmergencyRequestsResponse, error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	reqs, more, err := s.st.ListEmergencyRequests(ctx, id, emergencyScopes[m.GetScope()], id16(m.GetAfterRequestId()),
		pageSize(m.GetPageSize(), 256))
	if err != nil {
		return nil, err
	}
	res := &symbolonv1.ListEmergencyRequestsResponse{HasMore: more}
	for _, r := range reqs {
		res.Requests = append(res.Requests, &symbolonv1.EmergencyRequest{RequestId: r.ID[:], OwnerAccount: r.Owner[:],
			AuthorityId: r.Authority[:], RequesterAccount: r.Requester[:], Request: r.Request, CreatedAt: ts(r.Created),
			Vetoed: r.Vetoed, WaitSeconds: uint64Of(r.Wait)})
	}
	return res, nil
}

func (s emergencyServer) VetoEmergencyRequest(ctx context.Context, req *symbolonv1.VetoEmergencyRequestRequest) (*symbolonv1.VetoEmergencyRequestResponse, error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	return &symbolonv1.VetoEmergencyRequestResponse{}, s.st.VetoEmergencyRequest(ctx, id, id16(req.GetRequestId()))
}

func (s emergencyServer) PutEmergencyRelease(ctx context.Context, req *symbolonv1.PutEmergencyReleaseRequest) (*symbolonv1.PutEmergencyReleaseResponse, error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	return &symbolonv1.PutEmergencyReleaseResponse{}, s.st.PutEmergencyRelease(ctx, id, id16(req.GetRequestId()), req.GetEnvelope())
}

func (s emergencyServer) ListEmergencyReleases(ctx context.Context, req *symbolonv1.ListEmergencyReleasesRequest) (*symbolonv1.ListEmergencyReleasesResponse, error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	rels, err := s.st.ListEmergencyReleases(ctx, id, id16(req.GetRequestId()))
	if err != nil {
		return nil, err
	}
	res := &symbolonv1.ListEmergencyReleasesResponse{}
	for _, r := range rels {
		res.Releases = append(res.Releases, &symbolonv1.EmergencyRelease{TrusteeAccount: r.Trustee[:],
			Index: uint32(r.Index), Envelope: r.Envelope}) //nolint:gosec // G115: 1…16
	}
	return res, nil
}
