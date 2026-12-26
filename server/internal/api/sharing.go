package api

import (
	"context"
	"errors"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/server/internal/auth"
	"github.com/WayneNani/symbolon/server/internal/store"
)

// sharingServer implements SharingService (spec/05 §8, §9). Memberships are a client-maintained access mirror; the
// database enforces who may read and write.
type sharingServer struct{ *server }

func (s sharingServer) GetPeerAccountLog(ctx context.Context, m *symbolonv1.GetPeerAccountLogRequest) (*symbolonv1.GetPeerAccountLogResponse, error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	// An account the caller may not read is NotFound, indistinguishable from an unknown account.
	l, err := s.st.GetPeerLog(ctx, id, id16(m.GetAccountId()), int64Of(m.GetFromSeq()), pageSize(m.GetPageSize(), 64))
	if err != nil {
		return nil, err
	}
	return &symbolonv1.GetPeerAccountLogResponse{Entries: logEntries(l.Entries), HasMore: l.More,
		Truncated: l.Prefix}, nil
}

func memberships(in []store.Membership) []*symbolonv1.Membership {
	out := make([]*symbolonv1.Membership, len(in))
	for i, m := range in {
		out[i] = &symbolonv1.Membership{Id: m.ID[:], Role: m.Role}
	}
	return out
}

func (s sharingServer) ListVaults(ctx context.Context, req *symbolonv1.ListVaultsRequest) (*symbolonv1.ListVaultsResponse, error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	list, more, err := s.st.ListVaults(ctx, id, id16(req.GetAfterVaultId()), pageSize(req.GetPageSize(), 64))
	if err != nil {
		return nil, err
	}
	return &symbolonv1.ListVaultsResponse{Vaults: memberships(list), HasMore: more}, nil
}

func (s sharingServer) ListOrgs(ctx context.Context, req *symbolonv1.ListOrgsRequest) (*symbolonv1.ListOrgsResponse, error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	list, more, err := s.st.ListOrgs(ctx, id, id16(req.GetAfterOrgId()), pageSize(req.GetPageSize(), 64))
	if err != nil {
		return nil, err
	}
	return &symbolonv1.ListOrgsResponse{Orgs: memberships(list), HasMore: more}, nil
}

func (s sharingServer) SetVaultMember(ctx context.Context, m *symbolonv1.SetVaultMemberRequest) (*symbolonv1.SetVaultMemberResponse, error) {
	vault := id16(m.GetVaultId())
	id, err := vaultServer(s).vaultAccess(ctx, vault)
	if err == nil {
		err = s.st.SetVaultMember(ctx, id, vault, id16(m.GetAccountId()), m.GetRole(), int64Of(m.GetLogSeq()))
	}
	return &symbolonv1.SetVaultMemberResponse{}, err
}

func (s sharingServer) ListVaultMembers(ctx context.Context, m *symbolonv1.ListVaultMembersRequest) (*symbolonv1.ListVaultMembersResponse, error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	list, more, err := s.st.ListVaultMembers(ctx, id, id16(m.GetVaultId()), id16(m.GetAfterAccountId()), pageSize(m.GetPageSize(), 64))
	if err != nil {
		return nil, err
	}
	return &symbolonv1.ListVaultMembersResponse{Members: memberships(list), HasMore: more}, nil
}

func (s sharingServer) PutVaultEnvelope(ctx context.Context, m *symbolonv1.PutVaultEnvelopeRequest) (*symbolonv1.PutVaultEnvelopeResponse, error) {
	vault := id16(m.GetVaultId())
	id, err := vaultServer(s).vaultAccess(ctx, vault)
	var cursor int64
	if err == nil {
		cursor, err = s.st.PutVaultEnvelope(ctx, id, vault, id16(m.GetAccountId()), store.VaultEnvelope{
			ID: id16(m.GetEnvelopeId()), LogSeq: int64Of(m.GetLogSeq()), Payload: m.GetPayload()})
	}
	if err != nil {
		return nil, alreadyExists(err)
	}
	return &symbolonv1.PutVaultEnvelopeResponse{Cursor: uint64Of(cursor)}, nil
}

func (s sharingServer) GetVaultEnvelopes(ctx context.Context, m *symbolonv1.GetVaultEnvelopesRequest) (*symbolonv1.GetVaultEnvelopesResponse, error) {
	vault := id16(m.GetVaultId())
	id, err := vaultServer(s).vaultAccess(ctx, vault)
	if err != nil {
		return nil, err
	}
	list, more, err := s.st.GetVaultEnvelopes(ctx, id, vault, int64Of(m.GetAfterCursor()), pageSize(m.GetPageSize(), 16))
	if err != nil {
		return nil, err
	}
	res := &symbolonv1.GetVaultEnvelopesResponse{HasMore: more}
	for _, e := range list {
		res.Envelopes = append(res.Envelopes, &symbolonv1.VaultEnvelope{EnvelopeId: e.ID[:], LogSeq: uint64Of(e.LogSeq),
			Payload: e.Payload, Cursor: uint64Of(e.Cursor)})
	}
	return res, nil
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

func (s sharingServer) CreateOrg(ctx context.Context, req *symbolonv1.CreateOrgRequest) (*symbolonv1.CreateOrgResponse, error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	return &symbolonv1.CreateOrgResponse{}, alreadyExists(s.st.CreateOrg(ctx, id, id16(req.GetOrgId())))
}

func (s sharingServer) AppendOrgLogEntry(ctx context.Context, req *symbolonv1.AppendOrgLogEntryRequest) (*symbolonv1.AppendOrgLogEntryResponse, error) {
	org := id16(req.GetOrgId())
	id, err := s.orgAccess(ctx, org)
	if err == nil {
		err = s.st.AppendLog(ctx, id, store.KindOrg, org, logAppend(req.GetEntry()))
	}
	return &symbolonv1.AppendOrgLogEntryResponse{}, err
}

func (s sharingServer) GetOrgLog(ctx context.Context, m *symbolonv1.GetOrgLogRequest) (*symbolonv1.GetOrgLogResponse, error) {
	org := id16(m.GetOrgId())
	id, err := s.orgAccess(ctx, org)
	if err != nil {
		return nil, err
	}
	entries, more, err := s.logPage(ctx, id, store.KindOrg, org, m)
	return &symbolonv1.GetOrgLogResponse{Entries: entries, HasMore: more}, err
}

func (s sharingServer) SetOrgMember(ctx context.Context, m *symbolonv1.SetOrgMemberRequest) (*symbolonv1.SetOrgMemberResponse, error) {
	org := id16(m.GetOrgId())
	id, err := s.orgAccess(ctx, org)
	if err == nil {
		err = s.st.SetOrgMember(ctx, id, org, id16(m.GetAccountId()), m.GetRole())
	}
	return &symbolonv1.SetOrgMemberResponse{}, err
}

func (s sharingServer) CreateOrgInvite(ctx context.Context, m *symbolonv1.CreateOrgInviteRequest) (*symbolonv1.CreateOrgInviteResponse, error) {
	org := id16(m.GetOrgId())
	id, err := s.orgAccess(ctx, org)
	if err != nil {
		return nil, err
	}
	expires, err := s.st.CreateOrgInvite(ctx, id, org, id16(m.GetInviteId()), m.GetTokenHash())
	if err != nil {
		return nil, alreadyExists(err)
	}
	return &symbolonv1.CreateOrgInviteResponse{ExpiresAt: ts(expires)}, nil
}

func (s sharingServer) RedeemOrgInvite(ctx context.Context, m *symbolonv1.RedeemOrgInviteRequest) (*symbolonv1.RedeemOrgInviteResponse, error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	return &symbolonv1.RedeemOrgInviteResponse{}, s.st.RedeemOrgInvite(ctx, id, id16(m.GetOrgId()), auth.OrgInviteHash(m.GetSecret()))
}

func (s sharingServer) ListOrgInvites(ctx context.Context, m *symbolonv1.ListOrgInvitesRequest) (*symbolonv1.ListOrgInvitesResponse, error) {
	org := id16(m.GetOrgId())
	id, err := s.orgAccess(ctx, org)
	if err != nil {
		return nil, err
	}
	list, err := s.st.ListOrgInvites(ctx, id, org, pageSize(m.GetPageSize(), 32))
	if err != nil {
		return nil, err
	}
	res := &symbolonv1.ListOrgInvitesResponse{}
	for _, v := range list {
		inv := &symbolonv1.OrgInvite{InviteId: v.ID[:], ExpiresAt: ts(v.Expires)}
		if v.RedeemedBy != (store.ID{}) {
			inv.RedeemedBy = v.RedeemedBy[:]
		}
		res.Invites = append(res.Invites, inv)
	}
	return res, nil
}
