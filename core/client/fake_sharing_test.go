package client_test

import (
	"context"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/api/gen/symbolon/v1/symbolonv1connect"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// fakeSharing serves SharingService over memserver (pages of f.page elements).
type fakeSharing struct{ f *fake }

var _ symbolonv1connect.SharingServiceHandler = fakeSharing{}

func (s fakeSharing) GetPeerAccountLog(ctx context.Context, req *connect.Request[symbolonv1.GetPeerAccountLogRequest]) (*connect.Response[symbolonv1.GetPeerAccountLogResponse], error) {
	m, err := s.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	raw, err := m.GetLog(ctx, logs.LogID{Kind: logs.KindAccount, ID: id(req.Msg.GetAccountId())}, req.Msg.GetFromSeq())
	if err != nil {
		return nil, codeOf(err)
	}
	entries, more := logEntries(raw, req.Msg.GetFromSeq(), s.f.pageSize())
	return connect.NewResponse(&symbolonv1.GetPeerAccountLogResponse{Entries: entries, HasMore: more}), nil
}

func memberships(list []sync.Membership, after []byte, page int) ([]*symbolonv1.Membership, bool) {
	var out []*symbolonv1.Membership
	for _, m := range list {
		if len(after) > 0 && string(m.ID[:]) <= string(after) {
			continue
		}
		if len(out) == page {
			return out, true
		}
		out = append(out, &symbolonv1.Membership{Id: m.ID[:], Role: m.Role})
	}
	return out, false
}

func (s fakeSharing) ListVaults(ctx context.Context, req *connect.Request[symbolonv1.ListVaultsRequest]) (*connect.Response[symbolonv1.ListVaultsResponse], error) {
	m, err := s.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	list, _ := m.ListVaults(ctx)
	out, more := memberships(list, req.Msg.GetAfterVaultId(), s.f.pageSize())
	return connect.NewResponse(&symbolonv1.ListVaultsResponse{Vaults: out, HasMore: more}), nil
}

func (s fakeSharing) ListVaultMembers(ctx context.Context, req *connect.Request[symbolonv1.ListVaultMembersRequest]) (*connect.Response[symbolonv1.ListVaultMembersResponse], error) {
	m, err := s.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	list, err := m.ListVaultMembers(ctx, id(req.Msg.GetVaultId()))
	if err != nil {
		return nil, codeOf(err)
	}
	out, more := memberships(list, req.Msg.GetAfterAccountId(), s.f.pageSize())
	return connect.NewResponse(&symbolonv1.ListVaultMembersResponse{Members: out, HasMore: more}), nil
}

func (s fakeSharing) ListOrgs(ctx context.Context, req *connect.Request[symbolonv1.ListOrgsRequest]) (*connect.Response[symbolonv1.ListOrgsResponse], error) {
	m, err := s.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	list, _ := m.ListOrgs(ctx)
	out, more := memberships(list, req.Msg.GetAfterOrgId(), s.f.pageSize())
	return connect.NewResponse(&symbolonv1.ListOrgsResponse{Orgs: out, HasMore: more}), nil
}

func (s fakeSharing) SetVaultMember(ctx context.Context, req *connect.Request[symbolonv1.SetVaultMemberRequest]) (*connect.Response[symbolonv1.SetVaultMemberResponse], error) {
	m, err := s.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	r := req.Msg
	if err := m.SetVaultMember(ctx, id(r.GetVaultId()), id(r.GetAccountId()), r.GetRole(), r.GetLogSeq()); err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.SetVaultMemberResponse{}), nil
}

func (s fakeSharing) PutVaultEnvelope(ctx context.Context, req *connect.Request[symbolonv1.PutVaultEnvelopeRequest]) (*connect.Response[symbolonv1.PutVaultEnvelopeResponse], error) {
	m, err := s.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	r := req.Msg
	c, err := m.PutVaultEnvelope(ctx, id(r.GetVaultId()), id(r.GetAccountId()), r.GetLogSeq(), r.GetPayload())
	if err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.PutVaultEnvelopeResponse{Cursor: c}), nil
}

func (s fakeSharing) GetVaultEnvelopes(ctx context.Context, req *connect.Request[symbolonv1.GetVaultEnvelopesRequest]) (*connect.Response[symbolonv1.GetVaultEnvelopesResponse], error) {
	m, err := s.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	list, err := m.GetVaultEnvelopes(ctx, id(req.Msg.GetVaultId()), req.Msg.GetAfterCursor())
	if err != nil {
		return nil, codeOf(err)
	}
	res := &symbolonv1.GetVaultEnvelopesResponse{}
	for i, e := range list {
		if i == s.f.pageSize() {
			res.HasMore = true
			break
		}
		res.Envelopes = append(res.Envelopes, &symbolonv1.VaultEnvelope{EnvelopeId: e.ID[:], LogSeq: *e.LogSeq,
			Payload: e.Payload, Cursor: e.Cursor})
	}
	return connect.NewResponse(res), nil
}

func (s fakeSharing) CreateOrg(ctx context.Context, req *connect.Request[symbolonv1.CreateOrgRequest]) (*connect.Response[symbolonv1.CreateOrgResponse], error) {
	m, err := s.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	if err := m.CreateOrg(ctx, id(req.Msg.GetOrgId())); err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.CreateOrgResponse{}), nil
}

func (s fakeSharing) AppendOrgLogEntry(ctx context.Context, req *connect.Request[symbolonv1.AppendOrgLogEntryRequest]) (*connect.Response[symbolonv1.AppendOrgLogEntryResponse], error) {
	m, err := s.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	if err := m.AppendLog(ctx, logs.LogID{Kind: logs.KindOrg, ID: id(req.Msg.GetOrgId())}, logAppend(req.Msg.GetEntry())); err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.AppendOrgLogEntryResponse{}), nil
}

func (s fakeSharing) GetOrgLog(ctx context.Context, req *connect.Request[symbolonv1.GetOrgLogRequest]) (*connect.Response[symbolonv1.GetOrgLogResponse], error) {
	m, err := s.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	raw, err := m.GetLog(ctx, logs.LogID{Kind: logs.KindOrg, ID: id(req.Msg.GetOrgId())}, req.Msg.GetFromSeq())
	if err != nil {
		return nil, codeOf(err)
	}
	entries, more := logEntries(raw, req.Msg.GetFromSeq(), s.f.pageSize())
	return connect.NewResponse(&symbolonv1.GetOrgLogResponse{Entries: entries, HasMore: more}), nil
}

func (s fakeSharing) SetOrgMember(ctx context.Context, req *connect.Request[symbolonv1.SetOrgMemberRequest]) (*connect.Response[symbolonv1.SetOrgMemberResponse], error) {
	m, err := s.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	r := req.Msg
	if err := m.SetOrgMember(ctx, id(r.GetOrgId()), id(r.GetAccountId()), r.GetRole()); err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.SetOrgMemberResponse{}), nil
}

func (s fakeSharing) CreateOrgInvite(ctx context.Context, req *connect.Request[symbolonv1.CreateOrgInviteRequest]) (*connect.Response[symbolonv1.CreateOrgInviteResponse], error) {
	m, err := s.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	r := req.Msg
	if err := m.CreateOrgInvite(ctx, id(r.GetOrgId()), id(r.GetInviteId()), logs.Hash(r.GetTokenHash())); err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.CreateOrgInviteResponse{}), nil
}

func (s fakeSharing) RedeemOrgInvite(ctx context.Context, req *connect.Request[symbolonv1.RedeemOrgInviteRequest]) (*connect.Response[symbolonv1.RedeemOrgInviteResponse], error) {
	m, err := s.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	if err := m.RedeemOrgInvite(ctx, id(req.Msg.GetOrgId()), req.Msg.GetSecret()); err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.RedeemOrgInviteResponse{}), nil
}

func (s fakeSharing) ListOrgInvites(ctx context.Context, req *connect.Request[symbolonv1.ListOrgInvitesRequest]) (*connect.Response[symbolonv1.ListOrgInvitesResponse], error) {
	m, err := s.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	list, err := m.ListOrgInvites(ctx, id(req.Msg.GetOrgId()))
	if err != nil {
		return nil, codeOf(err)
	}
	res := &symbolonv1.ListOrgInvitesResponse{}
	for _, v := range list {
		inv := &symbolonv1.OrgInvite{InviteId: v.ID[:]}
		if v.RedeemedBy != (logs.ID{}) {
			inv.RedeemedBy = v.RedeemedBy[:]
		}
		res.Invites = append(res.Invites, inv)
	}
	return connect.NewResponse(res), nil
}
