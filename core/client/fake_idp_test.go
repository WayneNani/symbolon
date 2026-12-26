package client_test

import (
	"context"

	"google.golang.org/protobuf/types/known/timestamppb"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/api/gen/symbolon/v1/symbolonv1connect"
	"github.com/WayneNani/symbolon/core/logs"
)

// fakeIdP serves IdPService over memserver (spec/24).
type fakeIdP struct{ f *fake }

var _ symbolonv1connect.IdPServiceHandler = fakeIdP{}

func (h fakeIdP) GetOrgIdP(ctx context.Context, req *symbolonv1.GetOrgIdPRequest) (*symbolonv1.GetOrgIdPResponse, error) {
	m, err := h.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	v, err := m.GetOrgIdP(ctx, id(req.GetOrgId()))
	if err != nil {
		return nil, codeOf(err)
	}
	res := &symbolonv1.GetOrgIdPResponse{PolicySeq: v.PolicySeq, SubjectBound: v.SubjectBound}
	if v.Policy != nil {
		res.Idp = &symbolonv1.OrgIdP{Issuer: v.Policy.Issuer, ClientId: v.Policy.ClientID,
			MaxAge: uint32(v.Policy.MaxAge), Group: v.Policy.Group}
	}
	for _, vault := range v.Vaults {
		res.LinkedVaultIds = append(res.LinkedVaultIds, vault[:])
	}
	return res, nil
}

func (h fakeIdP) SetOrgIdP(ctx context.Context, req *symbolonv1.SetOrgIdPRequest) (*symbolonv1.SetOrgIdPResponse, error) {
	m, err := h.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	p := req.GetIdp()
	if err := m.SetOrgIdP(ctx, id(req.GetOrgId()), logs.IdPPolicy{Issuer: p.GetIssuer(), ClientID: p.GetClientId(),
		MaxAge: uint64(p.GetMaxAge()), Group: p.GetGroup()}, req.GetPolicySeq()); err != nil {
		return nil, codeOf(err)
	}
	return &symbolonv1.SetOrgIdPResponse{}, nil
}

func (h fakeIdP) ClearOrgIdP(ctx context.Context, req *symbolonv1.ClearOrgIdPRequest) (*symbolonv1.ClearOrgIdPResponse, error) {
	m, err := h.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	return &symbolonv1.ClearOrgIdPResponse{}, codeOf(m.ClearOrgIdP(ctx, id(req.GetOrgId())))
}

func (h fakeIdP) LinkVaultOrg(ctx context.Context, req *symbolonv1.LinkVaultOrgRequest) (*symbolonv1.LinkVaultOrgResponse, error) {
	m, err := h.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	return &symbolonv1.LinkVaultOrgResponse{}, codeOf(m.LinkVaultOrg(ctx, id(req.GetVaultId()), id(req.GetOrgId())))
}

func (h fakeIdP) PresentIdPAssertion(ctx context.Context, req *symbolonv1.PresentIdPAssertionRequest) (*symbolonv1.PresentIdPAssertionResponse, error) {
	m, err := h.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	until, err := m.PresentIdPAssertion(ctx, id(req.GetOrgId()), req.GetIdToken())
	if err != nil {
		return nil, codeOf(err)
	}
	return &symbolonv1.PresentIdPAssertionResponse{ValidUntil: &timestamppb.Timestamp{
		Seconds: int64(until)}}, nil
}

func (h fakeIdP) ResetIdPSubject(ctx context.Context, req *symbolonv1.ResetIdPSubjectRequest) (*symbolonv1.ResetIdPSubjectResponse, error) {
	m, err := h.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	return &symbolonv1.ResetIdPSubjectResponse{}, codeOf(m.ResetIdPSubject(ctx, id(req.GetOrgId()), id(req.GetAccountId())))
}
