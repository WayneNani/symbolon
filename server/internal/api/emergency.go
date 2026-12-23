package api

import (
	"context"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/server/internal/store"
)

// emergencyServer implements EmergencyService (spec/12 §8). Shares, requests and releases are opaque to the
// server; the rules it enforces (EA-27) live in the definer functions of migration 00013.
type emergencyServer struct{ *server }

func (s emergencyServer) CreateEmergencySetup(ctx context.Context, req *connect.Request[symbolonv1.CreateEmergencySetupRequest]) (*connect.Response[symbolonv1.CreateEmergencySetupResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	m := req.Msg
	n := store.NewEmergencySetup{Authority: id16(m.GetAuthorityId()), Threshold: int(m.GetThreshold()),
		Wait: int64Of(m.GetWaitSeconds())}
	for _, sh := range m.GetShares() {
		n.Shares = append(n.Shares, store.EmergencyShareUpload{Trustee: id16(sh.GetTrusteeAccount()),
			Index: int(sh.GetIndex()), Envelope: sh.GetEnvelope()})
	}
	if err := s.st.CreateEmergencySetup(ctx, id, n); err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.CreateEmergencySetupResponse{}), nil
}

func (s emergencyServer) DeleteEmergencySetup(ctx context.Context, req *connect.Request[symbolonv1.DeleteEmergencySetupRequest]) (*connect.Response[symbolonv1.DeleteEmergencySetupResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	if err := s.st.DeleteEmergencySetup(ctx, id, id16(req.Msg.GetAuthorityId())); err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.DeleteEmergencySetupResponse{}), nil
}

func (s emergencyServer) ListEmergencyShares(ctx context.Context, req *connect.Request[symbolonv1.ListEmergencySharesRequest]) (*connect.Response[symbolonv1.ListEmergencySharesResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	m := req.Msg
	shares, more, err := s.st.ListEmergencyShares(ctx, id, store.EmergencySharesPage{Owner: id16(m.GetOwnerAccount()),
		AfterOwner: id16(m.GetAfterOwnerAccount()), AfterAuthority: id16(m.GetAfterAuthorityId()),
		Limit: pageSize(m.GetPageSize(), 256)})
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	res := &symbolonv1.ListEmergencySharesResponse{HasMore: more}
	for _, sh := range shares {
		res.Shares = append(res.Shares, &symbolonv1.EmergencyShare{OwnerAccount: sh.Owner[:], AuthorityId: sh.Authority[:],
			Index: uint32(sh.Index), Envelope: sh.Envelope, Threshold: uint32(sh.Threshold), //nolint:gosec // G115: 1…16
			WaitSeconds: uint64Of(sh.Wait)})
	}
	return connect.NewResponse(res), nil
}

func (s emergencyServer) CreateEmergencyRequest(ctx context.Context, req *connect.Request[symbolonv1.CreateEmergencyRequestRequest]) (*connect.Response[symbolonv1.CreateEmergencyRequestResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	m := req.Msg
	at, err := s.st.CreateEmergencyRequest(ctx, id, id16(m.GetRequestId()), id16(m.GetOwnerAccount()),
		id16(m.GetAuthorityId()), m.GetRequest())
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.CreateEmergencyRequestResponse{CreatedAt: ts(at)}), nil
}

// emergencyScopes maps the scopes of the API (validated: every value is known).
var emergencyScopes = map[symbolonv1.EmergencyScope]store.EmergencyScope{
	symbolonv1.EmergencyScope_EMERGENCY_SCOPE_UNSPECIFIED: store.EmergencyAll,
	symbolonv1.EmergencyScope_EMERGENCY_SCOPE_OWN:         store.EmergencyOwn,
	symbolonv1.EmergencyScope_EMERGENCY_SCOPE_TRUSTEE:     store.EmergencyTrustee,
}

func (s emergencyServer) ListEmergencyRequests(ctx context.Context, req *connect.Request[symbolonv1.ListEmergencyRequestsRequest]) (*connect.Response[symbolonv1.ListEmergencyRequestsResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	m := req.Msg
	reqs, more, err := s.st.ListEmergencyRequests(ctx, id, emergencyScopes[m.GetScope()], id16(m.GetAfterRequestId()),
		pageSize(m.GetPageSize(), 256))
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	res := &symbolonv1.ListEmergencyRequestsResponse{HasMore: more}
	for _, r := range reqs {
		res.Requests = append(res.Requests, &symbolonv1.EmergencyRequest{RequestId: r.ID[:], OwnerAccount: r.Owner[:],
			AuthorityId: r.Authority[:], RequesterAccount: r.Requester[:], Request: r.Request, CreatedAt: ts(r.Created),
			Vetoed: r.Vetoed, WaitSeconds: uint64Of(r.Wait)})
	}
	return connect.NewResponse(res), nil
}

func (s emergencyServer) VetoEmergencyRequest(ctx context.Context, req *connect.Request[symbolonv1.VetoEmergencyRequestRequest]) (*connect.Response[symbolonv1.VetoEmergencyRequestResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	if err := s.st.VetoEmergencyRequest(ctx, id, id16(req.Msg.GetRequestId())); err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.VetoEmergencyRequestResponse{}), nil
}

func (s emergencyServer) PutEmergencyRelease(ctx context.Context, req *connect.Request[symbolonv1.PutEmergencyReleaseRequest]) (*connect.Response[symbolonv1.PutEmergencyReleaseResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	if err := s.st.PutEmergencyRelease(ctx, id, id16(req.Msg.GetRequestId()), req.Msg.GetEnvelope()); err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.PutEmergencyReleaseResponse{}), nil
}

func (s emergencyServer) ListEmergencyReleases(ctx context.Context, req *connect.Request[symbolonv1.ListEmergencyReleasesRequest]) (*connect.Response[symbolonv1.ListEmergencyReleasesResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	rels, err := s.st.ListEmergencyReleases(ctx, id, id16(req.Msg.GetRequestId()))
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	res := &symbolonv1.ListEmergencyReleasesResponse{}
	for _, r := range rels {
		res.Releases = append(res.Releases, &symbolonv1.EmergencyRelease{TrusteeAccount: r.Trustee[:],
			Index: uint32(r.Index), Envelope: r.Envelope}) //nolint:gosec // G115: 1…16
	}
	return connect.NewResponse(res), nil
}
