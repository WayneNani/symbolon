package client

import (
	"bytes"
	"context"
	"errors"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Sharing (spec/05 §8, §9; SharingService). Memberships are the server's access mirror; nothing returned here is
// trusted beyond discovery.

const (
	membershipPage = 256
	invitePage     = 32
	secretSize     = 16
)

// listMemberships follows the pages of ListVaults, ListOrgs or ListVaultMembers.
func (s *Session) listMemberships(page func(after []byte) ([]*symbolonv1.Membership, bool, error)) ([]sync.Membership, error) {
	p := s.pager()
	var out []sync.Membership
	var after []byte
	for {
		list, hasMore, err := page(after)
		if err != nil {
			return nil, err
		}
		next := after
		for _, m := range list {
			id, err := toID(m.GetId())
			if err != nil {
				return nil, err
			}
			if err := p.add(len(m.GetId()) + len(m.GetRole())); err != nil {
				return nil, err
			}
			out = append(out, sync.Membership{ID: id, Role: m.GetRole()})
			next = m.GetId()
		}
		again, err := more(hasMore, len(list), bytes.Compare(next, after) > 0)
		if err != nil {
			return nil, err
		}
		if !again {
			return out, nil
		}
		after = next
	}
}

// ListVaults implements sync.Transport, page by page.
func (s *Session) ListVaults(ctx context.Context) ([]sync.Membership, error) {
	return s.listMemberships(func(after []byte) ([]*symbolonv1.Membership, bool, error) {
		r, err := unary(ctx, s, s.svc.share.ListVaults, &symbolonv1.ListVaultsRequest{AfterVaultId: after,
			PageSize: membershipPage})
		return r.GetVaults(), r.GetHasMore(), err
	})
}

// ListOrgs implements sync.Transport, page by page.
func (s *Session) ListOrgs(ctx context.Context) ([]sync.Membership, error) {
	return s.listMemberships(func(after []byte) ([]*symbolonv1.Membership, bool, error) {
		r, err := unary(ctx, s, s.svc.share.ListOrgs, &symbolonv1.ListOrgsRequest{AfterOrgId: after,
			PageSize: membershipPage})
		return r.GetOrgs(), r.GetHasMore(), err
	})
}

// ListVaultMembers implements sync.Transport, page by page.
func (s *Session) ListVaultMembers(ctx context.Context, vault sync.ID) ([]sync.Membership, error) {
	out, err := s.listMemberships(func(after []byte) ([]*symbolonv1.Membership, bool, error) {
		r, err := unary(ctx, s, s.svc.share.ListVaultMembers, &symbolonv1.ListVaultMembersRequest{VaultId: vault[:],
			AfterAccountId: after, PageSize: membershipPage})
		return r.GetMembers(), r.GetHasMore(), err
	})
	if errors.Is(err, ErrUnimplemented) {
		return nil, sync.ErrOldServer
	}
	return out, err
}

// SetVaultMember implements sync.Transport.
func (s *Session) SetVaultMember(ctx context.Context, vault, account sync.ID, role string, logSeq uint64) error {
	_, err := unary(ctx, s, s.svc.share.SetVaultMember, &symbolonv1.SetVaultMemberRequest{VaultId: vault[:],
		AccountId: account[:], Role: role, LogSeq: &logSeq})
	return err
}

// PutVaultEnvelope implements sync.Transport.
func (s *Session) PutVaultEnvelope(ctx context.Context, vault, account sync.ID, logSeq uint64,
	payload []byte) (uint64, error) {
	if err := checkSize(payload, maxEnvelope); err != nil {
		return 0, err
	}
	id := logs.NewID()
	res, err := unary(ctx, s, s.svc.share.PutVaultEnvelope, &symbolonv1.PutVaultEnvelopeRequest{VaultId: vault[:],
		AccountId: account[:], EnvelopeId: id[:], LogSeq: logSeq, Payload: payload})
	if err != nil {
		return 0, err
	}
	return res.GetCursor(), nil
}

// GetVaultEnvelopes implements sync.Transport, page by page.
func (s *Session) GetVaultEnvelopes(ctx context.Context, vault sync.ID, after uint64) ([]sync.Envelope, error) {
	p := s.pager()
	var out []sync.Envelope
	for {
		r, err := unary(ctx, s, s.svc.share.GetVaultEnvelopes, &symbolonv1.GetVaultEnvelopesRequest{VaultId: vault[:],
			AfterCursor: after, PageSize: envelopePage})
		if err != nil {
			return nil, err
		}
		next := after
		for _, e := range r.GetEnvelopes() {
			id, err := toID(e.GetEnvelopeId())
			if err != nil {
				return nil, err
			}
			if err := p.add(len(e.GetPayload())); err != nil {
				return nil, err
			}
			seq := e.GetLogSeq()
			out = append(out, sync.Envelope{ID: id, Recipient: s.accountBytes(), LogSeq: &seq, Payload: e.GetPayload(),
				Cursor: e.GetCursor()})
			next = e.GetCursor()
		}
		again, err := more(r.GetHasMore(), len(r.GetEnvelopes()), next > after)
		if err != nil {
			return nil, err
		}
		if !again {
			return out, nil
		}
		after = next
	}
}

func (s *Session) accountBytes() []byte {
	a := s.Account()
	return a[:]
}

// CreateOrg implements sync.Transport.
func (s *Session) CreateOrg(ctx context.Context, org sync.ID) error {
	_, err := unary(ctx, s, s.svc.share.CreateOrg, &symbolonv1.CreateOrgRequest{OrgId: org[:]})
	return err
}

// SetOrgMember implements sync.Transport.
func (s *Session) SetOrgMember(ctx context.Context, org, account sync.ID, role string) error {
	_, err := unary(ctx, s, s.svc.share.SetOrgMember, &symbolonv1.SetOrgMemberRequest{OrgId: org[:],
		AccountId: account[:], Role: role})
	return err
}

// CreateOrgInvite implements sync.Transport.
func (s *Session) CreateOrgInvite(ctx context.Context, org, invite sync.ID, tokenHash sync.Hash) error {
	_, err := unary(ctx, s, s.svc.share.CreateOrgInvite, &symbolonv1.CreateOrgInviteRequest{OrgId: org[:],
		InviteId: invite[:], TokenHash: tokenHash[:]})
	return err
}

// RedeemOrgInvite implements sync.Transport.
func (s *Session) RedeemOrgInvite(ctx context.Context, org sync.ID, secret []byte) error {
	if len(secret) != secretSize {
		return sync.ErrInvalid
	}
	_, err := unary(ctx, s, s.svc.share.RedeemOrgInvite, &symbolonv1.RedeemOrgInviteRequest{OrgId: org[:],
		Secret: secret})
	return err
}

// ListOrgInvites implements sync.Transport.
func (s *Session) ListOrgInvites(ctx context.Context, org sync.ID) ([]sync.OrgInvite, error) {
	r, err := unary(ctx, s, s.svc.share.ListOrgInvites, &symbolonv1.ListOrgInvitesRequest{OrgId: org[:],
		PageSize: invitePage})
	if err != nil {
		return nil, err
	}
	if len(r.GetInvites()) > invitePage {
		return nil, ErrProtocol
	}
	out := make([]sync.OrgInvite, 0, len(r.GetInvites()))
	for _, v := range r.GetInvites() {
		id, err := toID(v.GetInviteId())
		if err != nil {
			return nil, err
		}
		inv := sync.OrgInvite{ID: id}
		if len(v.GetRedeemedBy()) > 0 {
			if inv.RedeemedBy, err = toID(v.GetRedeemedBy()); err != nil {
				return nil, err
			}
		}
		out = append(out, inv)
	}
	return out, nil
}

// ListVaults implements sync.Transport: forbidden.
func (*MachineSession) ListVaults(context.Context) ([]sync.Membership, error) {
	return nil, sync.ErrForbidden
}

// ListVaultMembers implements sync.Transport: forbidden.
func (*MachineSession) ListVaultMembers(context.Context, sync.ID) ([]sync.Membership, error) {
	return nil, sync.ErrForbidden
}

// SetVaultMember implements sync.Transport: forbidden.
func (*MachineSession) SetVaultMember(context.Context, sync.ID, sync.ID, string, uint64) error {
	return sync.ErrForbidden
}

// PutVaultEnvelope implements sync.Transport: forbidden.
func (*MachineSession) PutVaultEnvelope(context.Context, sync.ID, sync.ID, uint64, []byte) (uint64, error) {
	return 0, sync.ErrForbidden
}

// PutMachineEnvelope implements sync.Transport: forbidden.
func (*MachineSession) PutMachineEnvelope(context.Context, sync.ID, sync.ID, uint64, []byte) (uint64, error) {
	return 0, sync.ErrForbidden
}

// CreateOrg implements sync.Transport: forbidden.
func (*MachineSession) CreateOrg(context.Context, sync.ID) error { return sync.ErrForbidden }

// ListOrgs implements sync.Transport: forbidden.
func (*MachineSession) ListOrgs(context.Context) ([]sync.Membership, error) {
	return nil, sync.ErrForbidden
}

// SetOrgMember implements sync.Transport: forbidden.
func (*MachineSession) SetOrgMember(context.Context, sync.ID, sync.ID, string) error {
	return sync.ErrForbidden
}

// CreateOrgInvite implements sync.Transport: forbidden.
func (*MachineSession) CreateOrgInvite(context.Context, sync.ID, sync.ID, sync.Hash) error {
	return sync.ErrForbidden
}

// RedeemOrgInvite implements sync.Transport: forbidden.
func (*MachineSession) RedeemOrgInvite(context.Context, sync.ID, []byte) error {
	return sync.ErrForbidden
}

// ListOrgInvites implements sync.Transport: forbidden.
func (*MachineSession) ListOrgInvites(context.Context, sync.ID) ([]sync.OrgInvite, error) {
	return nil, sync.ErrForbidden
}
