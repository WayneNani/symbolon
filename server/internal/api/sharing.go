package api

import (
	"context"
	"errors"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/server/internal/auth"
	"github.com/WayneNani/symbolon/server/internal/store"
)

// sharingServer implements SharingService (spec/05 §8, §9). Memberships are a client-maintained access mirror; the
// database enforces who may read and write (migration 00005).
type sharingServer struct{ *server }

func (s sharingServer) GetPeerAccountLog(ctx context.Context, req *connect.Request[symbolonv1.GetPeerAccountLogRequest]) (*connect.Response[symbolonv1.GetPeerAccountLogResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	m := req.Msg
	// An account the caller may not read is NotFound, indistinguishable from an unknown account.
	l, err := s.st.GetPeerLog(ctx, id, id16(m.GetAccountId()), int64Of(m.GetFromSeq()), pageSize(m.GetPageSize(), 64))
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.GetPeerAccountLogResponse{Entries: logEntries(l.Entries), HasMore: l.More,
		Truncated: l.Prefix}), nil
}

func memberships(in []store.Membership) []*symbolonv1.Membership {
	out := make([]*symbolonv1.Membership, len(in))
	for i, m := range in {
		out[i] = &symbolonv1.Membership{Id: m.ID[:], Role: m.Role}
	}
	return out
}

func (s sharingServer) ListVaults(ctx context.Context, req *connect.Request[symbolonv1.ListVaultsRequest]) (*connect.Response[symbolonv1.ListVaultsResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	list, more, err := s.st.ListVaults(ctx, id, id16(req.Msg.GetAfterVaultId()), pageSize(req.Msg.GetPageSize(), 64))
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.ListVaultsResponse{Vaults: memberships(list), HasMore: more}), nil
}

func (s sharingServer) ListOrgs(ctx context.Context, req *connect.Request[symbolonv1.ListOrgsRequest]) (*connect.Response[symbolonv1.ListOrgsResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	list, more, err := s.st.ListOrgs(ctx, id, id16(req.Msg.GetAfterOrgId()), pageSize(req.Msg.GetPageSize(), 64))
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.ListOrgsResponse{Orgs: memberships(list), HasMore: more}), nil
}

func (s sharingServer) SetVaultMember(ctx context.Context, req *connect.Request[symbolonv1.SetVaultMemberRequest]) (*connect.Response[symbolonv1.SetVaultMemberResponse], error) {
	m := req.Msg
	vault := id16(m.GetVaultId())
	id, err := vaultServer(s).vaultAccess(ctx, vault)
	if err == nil {
		err = s.st.SetVaultMember(ctx, id, vault, id16(m.GetAccountId()), m.GetRole(), optInt64(m.LogSeq))
	}
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.SetVaultMemberResponse{}), nil
}

func (s sharingServer) ListVaultMembers(ctx context.Context, req *connect.Request[symbolonv1.ListVaultMembersRequest]) (*connect.Response[symbolonv1.ListVaultMembersResponse], error) {
	m := req.Msg
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	list, more, err := s.st.ListVaultMembers(ctx, id, id16(m.GetVaultId()), id16(m.GetAfterAccountId()), pageSize(m.GetPageSize(), 64))
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.ListVaultMembersResponse{Members: memberships(list), HasMore: more}), nil
}

func (s sharingServer) PutVaultEnvelope(ctx context.Context, req *connect.Request[symbolonv1.PutVaultEnvelopeRequest]) (*connect.Response[symbolonv1.PutVaultEnvelopeResponse], error) {
	m := req.Msg
	vault := id16(m.GetVaultId())
	id, err := vaultServer(s).vaultAccess(ctx, vault)
	var cursor int64
	if err == nil {
		cursor, err = s.st.PutVaultEnvelope(ctx, id, vault, id16(m.GetAccountId()), store.VaultEnvelope{
			ID: id16(m.GetEnvelopeId()), LogSeq: int64Of(m.GetLogSeq()), Payload: m.GetPayload()})
	}
	if err != nil {
		return nil, toConnect(ctx, alreadyExists(err))
	}
	return connect.NewResponse(&symbolonv1.PutVaultEnvelopeResponse{Cursor: uint64Of(cursor)}), nil
}

func (s sharingServer) GetVaultEnvelopes(ctx context.Context, req *connect.Request[symbolonv1.GetVaultEnvelopesRequest]) (*connect.Response[symbolonv1.GetVaultEnvelopesResponse], error) {
	m := req.Msg
	vault := id16(m.GetVaultId())
	id, err := vaultServer(s).vaultAccess(ctx, vault)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	list, more, err := s.st.GetVaultEnvelopes(ctx, id, vault, int64Of(m.GetAfterCursor()), pageSize(m.GetPageSize(), 16))
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	res := &symbolonv1.GetVaultEnvelopesResponse{HasMore: more}
	for _, e := range list {
		res.Envelopes = append(res.Envelopes, &symbolonv1.VaultEnvelope{EnvelopeId: e.ID[:], LogSeq: uint64Of(e.LogSeq),
			Payload: e.Payload, Cursor: uint64Of(e.Cursor)})
	}
	return connect.NewResponse(res), nil
}

// orgAccess returns the caller's identity after checking that it is a member of the org; a missing org or a
// non-member is PermissionDenied (the caller cannot tell which).
func (s sharingServer) orgAccess(ctx context.Context, org store.ID) (store.Identity, error) {
	id, err := identity(ctx)
	if err != nil {
		return id, err
	}
	if _, err := s.st.OrgRole(ctx, id, org); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return id, store.ErrForbidden
		}
		return id, err
	}
	return id, nil
}

func (s sharingServer) CreateOrg(ctx context.Context, req *connect.Request[symbolonv1.CreateOrgRequest]) (*connect.Response[symbolonv1.CreateOrgResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	if err := s.st.CreateOrg(ctx, id, id16(req.Msg.GetOrgId())); err != nil {
		return nil, toConnect(ctx, alreadyExists(err))
	}
	return connect.NewResponse(&symbolonv1.CreateOrgResponse{}), nil
}

func (s sharingServer) AppendOrgLogEntry(ctx context.Context, req *connect.Request[symbolonv1.AppendOrgLogEntryRequest]) (*connect.Response[symbolonv1.AppendOrgLogEntryResponse], error) {
	org := id16(req.Msg.GetOrgId())
	id, err := s.orgAccess(ctx, org)
	if err == nil {
		err = s.st.AppendLog(ctx, id, store.KindOrg, org, logAppend(req.Msg.GetEntry()))
	}
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.AppendOrgLogEntryResponse{}), nil
}

func (s sharingServer) GetOrgLog(ctx context.Context, req *connect.Request[symbolonv1.GetOrgLogRequest]) (*connect.Response[symbolonv1.GetOrgLogResponse], error) {
	m := req.Msg
	org := id16(m.GetOrgId())
	id, err := s.orgAccess(ctx, org)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	entries, more, err := s.st.GetLog(ctx, id, store.KindOrg, org, int64Of(m.GetFromSeq()), pageSize(m.GetPageSize(), 64))
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.GetOrgLogResponse{Entries: logEntries(entries), HasMore: more}), nil
}

func (s sharingServer) SetOrgMember(ctx context.Context, req *connect.Request[symbolonv1.SetOrgMemberRequest]) (*connect.Response[symbolonv1.SetOrgMemberResponse], error) {
	m := req.Msg
	org := id16(m.GetOrgId())
	id, err := s.orgAccess(ctx, org)
	if err == nil {
		err = s.st.SetOrgMember(ctx, id, org, id16(m.GetAccountId()), m.GetRole())
	}
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.SetOrgMemberResponse{}), nil
}

func (s sharingServer) CreateOrgInvite(ctx context.Context, req *connect.Request[symbolonv1.CreateOrgInviteRequest]) (*connect.Response[symbolonv1.CreateOrgInviteResponse], error) {
	m := req.Msg
	org := id16(m.GetOrgId())
	id, err := s.orgAccess(ctx, org)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	expires, err := s.st.CreateOrgInvite(ctx, id, org, id16(m.GetInviteId()), m.GetTokenHash())
	if err != nil {
		return nil, toConnect(ctx, alreadyExists(err))
	}
	return connect.NewResponse(&symbolonv1.CreateOrgInviteResponse{ExpiresAt: ts(expires)}), nil
}

func (s sharingServer) RedeemOrgInvite(ctx context.Context, req *connect.Request[symbolonv1.RedeemOrgInviteRequest]) (*connect.Response[symbolonv1.RedeemOrgInviteResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	m := req.Msg
	if err := s.st.RedeemOrgInvite(ctx, id, id16(m.GetOrgId()), auth.OrgInviteHash(m.GetSecret())); err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.RedeemOrgInviteResponse{}), nil
}

func (s sharingServer) ListOrgInvites(ctx context.Context, req *connect.Request[symbolonv1.ListOrgInvitesRequest]) (*connect.Response[symbolonv1.ListOrgInvitesResponse], error) {
	m := req.Msg
	org := id16(m.GetOrgId())
	id, err := s.orgAccess(ctx, org)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	list, err := s.st.ListOrgInvites(ctx, id, org, pageSize(m.GetPageSize(), 32))
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	res := &symbolonv1.ListOrgInvitesResponse{}
	for _, v := range list {
		inv := &symbolonv1.OrgInvite{InviteId: v.ID[:], ExpiresAt: ts(v.Expires)}
		if v.RedeemedBy != (store.ID{}) {
			inv.RedeemedBy = v.RedeemedBy[:]
		}
		res.Invites = append(res.Invites, inv)
	}
	return connect.NewResponse(res), nil
}
