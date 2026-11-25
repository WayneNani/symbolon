package client_test

import (
	"context"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/api/gen/symbolon/v1/symbolonv1connect"
	"github.com/WayneNani/symbolon/core/logs"
)

// fakeIdP serves IdPService over memserver (spec/24).
type fakeIdP struct{ f *fake }

var _ symbolonv1connect.IdPServiceHandler = fakeIdP{}

func (h fakeIdP) GetOrgIdP(ctx context.Context, req *connect.Request[symbolonv1.GetOrgIdPRequest]) (*connect.Response[symbolonv1.GetOrgIdPResponse], error) {
	m, err := h.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	v, err := m.GetOrgIdP(ctx, id(req.Msg.GetOrgId()))
	if err != nil {
		return nil, codeOf(err)
	}
	res := &symbolonv1.GetOrgIdPResponse{PolicySeq: v.PolicySeq, SubjectBound: v.SubjectBound}
	if v.Policy != nil {
		res.Idp = &symbolonv1.OrgIdP{Issuer: v.Policy.Issuer, ClientId: v.Policy.ClientID,
			MaxAge: uint32(v.Policy.MaxAge), Group: v.Policy.Group} //nolint:gosec // G115: at most 7 days
	}
	for _, vault := range v.Vaults {
		res.LinkedVaultIds = append(res.LinkedVaultIds, vault[:])
	}
	return connect.NewResponse(res), nil
}

func (h fakeIdP) SetOrgIdP(ctx context.Context, req *connect.Request[symbolonv1.SetOrgIdPRequest]) (*connect.Response[symbolonv1.SetOrgIdPResponse], error) {
	m, err := h.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	p := req.Msg.GetIdp()
	if err := m.SetOrgIdP(ctx, id(req.Msg.GetOrgId()), logs.IdPPolicy{Issuer: p.GetIssuer(), ClientID: p.GetClientId(),
		MaxAge: uint64(p.GetMaxAge()), Group: p.GetGroup()}, req.Msg.GetPolicySeq()); err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.SetOrgIdPResponse{}), nil
}

func (h fakeIdP) ClearOrgIdP(ctx context.Context, req *connect.Request[symbolonv1.ClearOrgIdPRequest]) (*connect.Response[symbolonv1.ClearOrgIdPResponse], error) {
	m, err := h.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	if err := m.ClearOrgIdP(ctx, id(req.Msg.GetOrgId())); err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.ClearOrgIdPResponse{}), nil
}

func (h fakeIdP) LinkVaultOrg(ctx context.Context, req *connect.Request[symbolonv1.LinkVaultOrgRequest]) (*connect.Response[symbolonv1.LinkVaultOrgResponse], error) {
	m, err := h.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	if err := m.LinkVaultOrg(ctx, id(req.Msg.GetVaultId()), id(req.Msg.GetOrgId())); err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.LinkVaultOrgResponse{}), nil
}

func (h fakeIdP) PresentIdPAssertion(ctx context.Context, req *connect.Request[symbolonv1.PresentIdPAssertionRequest]) (*connect.Response[symbolonv1.PresentIdPAssertionResponse], error) {
	m, err := h.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	until, err := m.PresentIdPAssertion(ctx, id(req.Msg.GetOrgId()), req.Msg.GetIdToken())
	if err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.PresentIdPAssertionResponse{ValidUntil: &timestamppb.Timestamp{
		Seconds: int64(until)}}), nil //nolint:gosec // G115: test clock
}

func (h fakeIdP) ResetIdPSubject(ctx context.Context, req *connect.Request[symbolonv1.ResetIdPSubjectRequest]) (*connect.Response[symbolonv1.ResetIdPSubjectResponse], error) {
	m, err := h.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	if err := m.ResetIdPSubject(ctx, id(req.Msg.GetOrgId()), id(req.Msg.GetAccountId())); err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.ResetIdPSubjectResponse{}), nil
}
