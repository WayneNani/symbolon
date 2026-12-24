package api_test

import (
	"context"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/server/internal/auth"
	"github.com/WayneNani/symbolon/server/internal/store"
)

// sharingCalls returns the matrix rows of SharingService. It creates org O owned by the owner, with reader and
// writer as members, and its genesis entry.
func sharingCalls(t *testing.T, e *env, owner, reader, writer, stranger *client, vault store.ID) map[string]call {
	t.Helper()
	ctx := context.Background()
	org := randID()
	must(owner.share.CreateOrg(ctx, req(&symbolonv1.CreateOrgRequest{OrgId: org[:]})))
	g, _ := appendEntry(0, nil)
	must(owner.share.AppendOrgLogEntry(ctx, req(&symbolonv1.AppendOrgLogEntryRequest{OrgId: org[:], Entry: g})))
	for _, c := range []*client{reader, writer} {
		if _, err := e.db.Admin.Exec(ctx, "insert into app.org_members (org_id, account_id, role) values ($1, $2, 'member')",
			org, c.account); err != nil {
			t.Fatal(err)
		}
	}
	invite := func() []byte {
		secret := randBytes(16)
		must(owner.share.CreateOrgInvite(ctx, req(&symbolonv1.CreateOrgInviteRequest{OrgId: org[:], InviteId: randBytes(16),
			TokenHash: auth.OrgInviteHash(secret)})))
		return secret
	}
	invite()
	nextOrg := func() (uint64, []byte) {
		var seq int64
		var hash []byte
		if err := e.db.Admin.QueryRow(ctx, "select seq, entry_hash from app.log_entries where log_kind = 'org' and log_id = $1 order by seq desc limit 1",
			org).Scan(&seq, &hash); err != nil {
			t.Fatal(err)
		}
		return uint64(seq + 1), hash
	}
	proposal := func() []byte {
		id := randBytes(16)
		must(owner.relay.PutOrgProposal(ctx, req(&symbolonv1.PutOrgProposalRequest{OrgId: org[:], ProposalId: id,
			Payload: []byte{1}, ExpiresAt: timestamppb.New(time.Now().Add(time.Hour))})))
		return id
	}
	held := proposal()
	accessReq := func(c *client) []byte {
		id := randBytes(16)
		must(c.access.PutAccessRequest(ctx, req(&symbolonv1.PutAccessRequestRequest{VaultId: vault[:], RequestId: id,
			Request: []byte{1}, ExpiresAt: timestamppb.New(time.Now().Add(time.Hour))})))
		return id
	}
	return map[string]call{
		"PutAccessRequest for the owner's vault": {"symbolon.v1.AccessService.PutAccessRequest", func(ctx context.Context, p *client) error {
			_, err := p.access.PutAccessRequest(ctx, req(&symbolonv1.PutAccessRequestRequest{VaultId: vault[:], RequestId: randBytes(16),
				Request: []byte{1}, ExpiresAt: timestamppb.New(time.Now().Add(time.Hour))}))
			return err
		}},
		"ListAccessRequests of the owner's vault": {"symbolon.v1.AccessService.ListAccessRequests", func(ctx context.Context, p *client) error {
			_, err := p.access.ListAccessRequests(ctx, req(&symbolonv1.ListAccessRequestsRequest{VaultId: vault[:]}))
			return err
		}},
		"ListOwnAccessRequests": {"symbolon.v1.AccessService.ListOwnAccessRequests", func(ctx context.Context, p *client) error {
			_, err := p.access.ListOwnAccessRequests(ctx, req(&symbolonv1.ListOwnAccessRequestsRequest{}))
			return err
		}},
		"DeleteAccessRequest of a reader's request": {"symbolon.v1.AccessService.DeleteAccessRequest", func(ctx context.Context, p *client) error {
			_, err := p.access.DeleteAccessRequest(ctx, req(&symbolonv1.DeleteAccessRequestRequest{VaultId: vault[:],
				RequestId: accessReq(reader)}))
			return err
		}},
		"PutOrgProposal for the owner's org": {"symbolon.v1.OrgRelayService.PutOrgProposal", func(ctx context.Context, p *client) error {
			_, err := p.relay.PutOrgProposal(ctx, req(&symbolonv1.PutOrgProposalRequest{OrgId: org[:], ProposalId: randBytes(16),
				Payload: []byte{1}, ExpiresAt: timestamppb.New(time.Now().Add(time.Hour))}))
			return err
		}},
		"PutOrgApproval of the owner's proposal": {"symbolon.v1.OrgRelayService.PutOrgApproval", func(ctx context.Context, p *client) error {
			_, err := p.relay.PutOrgApproval(ctx, req(&symbolonv1.PutOrgApprovalRequest{OrgId: org[:], ProposalId: held,
				Payload: []byte{2}}))
			return err
		}},
		"ListOrgProposals of the owner's org": {"symbolon.v1.OrgRelayService.ListOrgProposals", func(ctx context.Context, p *client) error {
			_, err := p.relay.ListOrgProposals(ctx, req(&symbolonv1.ListOrgProposalsRequest{OrgId: org[:]}))
			return err
		}},
		"DeleteOrgProposal of an owner's proposal": {"symbolon.v1.OrgRelayService.DeleteOrgProposal", func(ctx context.Context, p *client) error {
			_, err := p.relay.DeleteOrgProposal(ctx, req(&symbolonv1.DeleteOrgProposalRequest{OrgId: org[:], ProposalId: proposal()}))
			return err
		}},
		"GetPeerAccountLog of the reader's account": {"symbolon.v1.SharingService.GetPeerAccountLog", func(ctx context.Context, p *client) error {
			_, err := p.share.GetPeerAccountLog(ctx, req(&symbolonv1.GetPeerAccountLogRequest{AccountId: reader.account[:]}))
			return err
		}},
		"ListVaults": {"symbolon.v1.SharingService.ListVaults", func(ctx context.Context, p *client) error {
			_, err := p.share.ListVaults(ctx, req(&symbolonv1.ListVaultsRequest{}))
			return err
		}},
		"ListOrgs": {"symbolon.v1.SharingService.ListOrgs", func(ctx context.Context, p *client) error {
			_, err := p.share.ListOrgs(ctx, req(&symbolonv1.ListOrgsRequest{}))
			return err
		}},
		"SetVaultMember of the reader in the owner's vault": {"symbolon.v1.SharingService.SetVaultMember", func(ctx context.Context, p *client) error {
			_, err := p.share.SetVaultMember(ctx, req(&symbolonv1.SetVaultMemberRequest{VaultId: vault[:], LogSeq: new(uint64(0)), AccountId: reader.account[:], Role: "read"}))
			return err
		}},
		"ListVaultMembers of the owner's vault": {"symbolon.v1.SharingService.ListVaultMembers", func(ctx context.Context, p *client) error {
			_, err := p.share.ListVaultMembers(ctx, req(&symbolonv1.ListVaultMembersRequest{VaultId: vault[:]}))
			return err
		}},
		"PutVaultEnvelope for the reader of the owner's vault": {"symbolon.v1.SharingService.PutVaultEnvelope", func(ctx context.Context, p *client) error {
			_, err := p.share.PutVaultEnvelope(ctx, req(&symbolonv1.PutVaultEnvelopeRequest{VaultId: vault[:], AccountId: reader.account[:],
				EnvelopeId: randBytes(16), Payload: []byte("env")}))
			return err
		}},
		"GetVaultEnvelopes of the owner's vault": {"symbolon.v1.SharingService.GetVaultEnvelopes", func(ctx context.Context, p *client) error {
			_, err := p.share.GetVaultEnvelopes(ctx, req(&symbolonv1.GetVaultEnvelopesRequest{VaultId: vault[:]}))
			return err
		}},
		"CreateOrg": {"symbolon.v1.SharingService.CreateOrg", func(ctx context.Context, p *client) error {
			_, err := p.share.CreateOrg(ctx, req(&symbolonv1.CreateOrgRequest{OrgId: randBytes(16)}))
			return err
		}},
		"AppendOrgLogEntry to the owner's org": {"symbolon.v1.SharingService.AppendOrgLogEntry", func(ctx context.Context, p *client) error {
			seq, prev := nextOrg()
			entry, _ := appendEntry(seq, prev)
			_, err := p.share.AppendOrgLogEntry(ctx, req(&symbolonv1.AppendOrgLogEntryRequest{OrgId: org[:], Entry: entry}))
			return err
		}},
		"GetOrgLog of the owner's org": {"symbolon.v1.SharingService.GetOrgLog", func(ctx context.Context, p *client) error {
			_, err := p.share.GetOrgLog(ctx, req(&symbolonv1.GetOrgLogRequest{OrgId: org[:]}))
			return err
		}},
		"SetOrgMember of the reader in the owner's org": {"symbolon.v1.SharingService.SetOrgMember", func(ctx context.Context, p *client) error {
			_, err := p.share.SetOrgMember(ctx, req(&symbolonv1.SetOrgMemberRequest{OrgId: org[:], AccountId: reader.account[:], Role: "member"}))
			return err
		}},
		"CreateOrgInvite for the owner's org": {"symbolon.v1.SharingService.CreateOrgInvite", func(ctx context.Context, p *client) error {
			_, err := p.share.CreateOrgInvite(ctx, req(&symbolonv1.CreateOrgInviteRequest{OrgId: org[:], InviteId: randBytes(16),
				TokenHash: randBytes(32)}))
			return err
		}},
		"ListOrgInvites of the owner's org": {"symbolon.v1.SharingService.ListOrgInvites", func(ctx context.Context, p *client) error {
			_, err := p.share.ListOrgInvites(ctx, req(&symbolonv1.ListOrgInvitesRequest{OrgId: org[:]}))
			return err
		}},
		"RedeemOrgInvite of an owner's invitation": {"symbolon.v1.SharingService.RedeemOrgInvite", func(ctx context.Context, p *client) error {
			_, err := p.share.RedeemOrgInvite(ctx, req(&symbolonv1.RedeemOrgInviteRequest{OrgId: org[:], Secret: invite()}))
			if p == stranger { // the stranger stays a stranger for the other rows
				if _, derr := e.db.Admin.Exec(ctx, "delete from app.org_members where org_id = $1 and account_id = $2", org, p.account); derr != nil {
					t.Fatal(derr)
				}
			}
			return err
		}},
	}
}
