package client_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// TestSharing: the SharingService calls of the transport, page by page, against the honest fake.
func TestSharing(t *testing.T) {
	f := newFake(t)
	c := f.client()
	a, b := create(t, f, c, "alice"), create(t, f, c, "bob")
	org := logs.NewID()
	ok(t, a.s.CreateOrg(ctx, org))
	is(t, "org taken", a.s.CreateOrg(ctx, org), sync.ErrConflict)
	olog := logs.LogID{Kind: logs.KindOrg, ID: org}
	var prev *logs.Hash
	for seq := range uint64(3) {
		h := logs.Hash{byte(seq + 1)}
		ok(t, a.s.AppendLog(ctx, olog, sync.Append{Seq: seq, Prev: prev, Hash: h, Bytes: []byte{byte(seq)}}))
		prev = &h
	}
	ok(t, a.s.AppendLog(ctx, olog, sync.Append{Seq: 2, Prev: &logs.Hash{2}, Hash: logs.Hash{3}, Bytes: []byte{2}})) // repeat
	_, err := b.s.GetLog(ctx, olog, 0)
	is(t, "org log before joining", err, sync.ErrForbidden)
	secret := bytes.Repeat([]byte{7}, 16)
	inv := logs.NewID()
	ok(t, a.s.CreateOrgInvite(ctx, org, inv, sync.InviteHash(secret)))
	invs, err := a.s.ListOrgInvites(ctx, org)
	ok(t, err)
	if len(invs) != 1 || invs[0].ID != inv || invs[0].RedeemedBy != (logs.ID{}) {
		t.Fatalf("open invitation %+v", invs)
	}
	ok(t, b.s.RedeemOrgInvite(ctx, org, secret))
	is(t, "redeem twice", b.s.RedeemOrgInvite(ctx, org, secret), sync.ErrNotFound)
	invs, err = a.s.ListOrgInvites(ctx, org)
	ok(t, err)
	if len(invs) != 1 || invs[0].RedeemedBy != b.id {
		t.Fatalf("redeemed invitation %+v", invs)
	}
	got, err := b.s.GetLog(ctx, olog, 0)
	ok(t, err)
	if len(got) != 1 {
		t.Fatalf("an invited account reads %d org entries, want the genesis (SH-2)", len(got))
	}
	ok(t, a.s.SetOrgMember(ctx, org, b.id, "member")) // admitted (add-member)
	got, err = b.s.GetLog(ctx, olog, 0)
	ok(t, err)
	if len(got) != 3 {
		t.Fatalf("org log %d entries", len(got))
	}
	peer, err := a.s.GetLog(ctx, accountLog(b.id), 0)
	ok(t, err)
	if len(peer) != 1 {
		t.Fatalf("peer log %d", len(peer))
	}
	for range 2 {
		ok(t, a.s.CreateOrg(ctx, logs.NewID()))
	}
	orgs, err := a.s.ListOrgs(ctx)
	ok(t, err)
	if len(orgs) != 3 || orgs[0].Role != "owner" {
		t.Fatalf("orgs %+v", orgs)
	}

	// Vaults, membership and envelopes.
	vault := logs.NewID()
	ok(t, a.s.CreateVault(ctx, vault))
	is(t, "role from no entry", a.s.SetVaultMember(ctx, vault, b.id, "read", 0), sync.ErrConflict)
	ok(t, a.s.AppendLog(ctx, logs.LogID{Kind: logs.KindVault, ID: vault}, sync.Append{Hash: logs.Hash{1}, Bytes: []byte{1}}))
	ok(t, a.s.SetVaultMember(ctx, vault, b.id, "read", 0))
	for i := range 5 {
		_, err := a.s.PutVaultEnvelope(ctx, vault, b.id, uint64(i), []byte{byte(i)})
		ok(t, err)
	}
	_, err = a.s.PutMachineEnvelope(ctx, vault, logs.NewID(), 0, []byte{1})
	is(t, "machine without a role", err, sync.ErrForbidden)
	envs, err := b.s.GetVaultEnvelopes(ctx, vault, 0)
	ok(t, err)
	if len(envs) != 5 || *envs[4].LogSeq != 4 || !bytes.Equal(envs[4].Recipient, b.id[:]) {
		t.Fatalf("envelopes %d", len(envs))
	}
	for range 2 {
		ok(t, a.s.CreateVault(ctx, logs.NewID()))
	}
	vaults, err := b.s.ListVaults(ctx)
	ok(t, err)
	if len(vaults) != 1 || vaults[0].ID != vault || vaults[0].Role != "read" {
		t.Fatalf("bob's vaults %+v", vaults)
	}
	vaults, err = a.s.ListVaults(ctx)
	ok(t, err)
	if len(vaults) != 3 {
		t.Fatalf("alice's vaults %d", len(vaults))
	}
	members, err := a.s.ListVaultMembers(ctx, vault)
	ok(t, err)
	if len(members) != 2 || !slices.Contains(members, sync.Membership{ID: b.id, Role: "read"}) {
		t.Fatalf("members %+v", members)
	}
	is(t, "a reader lists members", second(b.s.ListVaultMembers(ctx, vault)), sync.ErrForbidden)
	const list = "/symbolon.v1.SharingService/ListVaultMembers"
	f.hook(list, func(connect.AnyRequest) (connect.AnyResponse, error) {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("unknown"))
	})
	is(t, "an older server", second(a.s.ListVaultMembers(ctx, vault)), sync.ErrOldServer)
	f.hook(list, nil)
	ok(t, a.s.SetOrgMember(ctx, org, b.id, ""))
	is(t, "not a member", a.s.SetOrgMember(ctx, org, b.id, ""), sync.ErrNotFound)
	is(t, "set member refused", b.s.SetVaultMember(ctx, vault, b.id, "admin", 0), sync.ErrForbidden)
}

// TestSharingMaliciousResponses: pages that do not advance, ids of the wrong size and lists over the limits.
func TestSharingMaliciousResponses(t *testing.T) {
	f := newFake(t)
	c := f.client(func(cfg *client.Config) { cfg.MaxTotal = 64 })
	a := create(t, f, c, "alice")
	s := a.s
	v := logs.NewID()
	m16 := func(id []byte) *symbolonv1.Membership { return &symbolonv1.Membership{Id: id, Role: "read"} }
	cases := []struct {
		name, procedure string
		res             any
		call            func() error
		want            error
	}{
		{"vault id short", "/symbolon.v1.SharingService/ListVaults",
			&symbolonv1.ListVaultsResponse{Vaults: []*symbolonv1.Membership{m16([]byte{1})}},
			func() error { return second(s.ListVaults(ctx)) }, client.ErrProtocol},
		{"vaults do not advance", "/symbolon.v1.SharingService/ListVaults",
			&symbolonv1.ListVaultsResponse{HasMore: true}, func() error { return second(s.ListVaults(ctx)) }, client.ErrProtocol},
		{"vaults over the limit", "/symbolon.v1.SharingService/ListVaults",
			&symbolonv1.ListVaultsResponse{Vaults: []*symbolonv1.Membership{{Id: make([]byte, 16), Role: string(make([]byte, 60))}}},
			func() error { return second(s.ListVaults(ctx)) }, client.ErrLimit},
		{"orgs page goes back", "/symbolon.v1.SharingService/ListOrgs",
			&symbolonv1.ListOrgsResponse{Orgs: []*symbolonv1.Membership{m16(make([]byte, 16))}, HasMore: true},
			func() error { return second(s.ListOrgs(ctx)) }, client.ErrProtocol},
		{"envelope id short", "/symbolon.v1.SharingService/GetVaultEnvelopes",
			&symbolonv1.GetVaultEnvelopesResponse{Envelopes: []*symbolonv1.VaultEnvelope{{EnvelopeId: []byte{1}}}},
			func() error { return second(s.GetVaultEnvelopes(ctx, v, 0)) }, client.ErrProtocol},
		{"envelopes over the limit", "/symbolon.v1.SharingService/GetVaultEnvelopes",
			&symbolonv1.GetVaultEnvelopesResponse{Envelopes: []*symbolonv1.VaultEnvelope{{EnvelopeId: make([]byte, 16), Payload: make([]byte, 65)}}},
			func() error { return second(s.GetVaultEnvelopes(ctx, v, 0)) }, client.ErrLimit},
		{"envelope cursor does not advance", "/symbolon.v1.SharingService/GetVaultEnvelopes",
			&symbolonv1.GetVaultEnvelopesResponse{Envelopes: []*symbolonv1.VaultEnvelope{{EnvelopeId: make([]byte, 16), Cursor: 1}}, HasMore: true},
			func() error { return second(s.GetVaultEnvelopes(ctx, v, 1)) }, client.ErrProtocol},
		{"too many invitations", "/symbolon.v1.SharingService/ListOrgInvites",
			&symbolonv1.ListOrgInvitesResponse{Invites: make([]*symbolonv1.OrgInvite, 33)},
			func() error { return second(s.ListOrgInvites(ctx, v)) }, client.ErrProtocol},
		{"invitation id short", "/symbolon.v1.SharingService/ListOrgInvites",
			&symbolonv1.ListOrgInvitesResponse{Invites: []*symbolonv1.OrgInvite{{InviteId: []byte{1}}}},
			func() error { return second(s.ListOrgInvites(ctx, v)) }, client.ErrProtocol},
		{"redeemer id short", "/symbolon.v1.SharingService/ListOrgInvites",
			&symbolonv1.ListOrgInvitesResponse{Invites: []*symbolonv1.OrgInvite{{InviteId: make([]byte, 16), RedeemedBy: []byte{1}}}},
			func() error { return second(s.ListOrgInvites(ctx, v)) }, client.ErrProtocol},
		{"peer log page empty but more", "/symbolon.v1.SharingService/GetPeerAccountLog",
			&symbolonv1.GetPeerAccountLogResponse{HasMore: true},
			func() error { return second(s.GetLog(ctx, accountLog(logs.NewID()), 0)) }, client.ErrProtocol},
		{"org log page empty but more", "/symbolon.v1.SharingService/GetOrgLog",
			&symbolonv1.GetOrgLogResponse{HasMore: true},
			func() error { return second(s.GetLog(ctx, logs.LogID{Kind: logs.KindOrg, ID: v}, 0)) }, client.ErrProtocol},
	}
	for _, tc := range cases {
		f.hook(tc.procedure, func(connect.AnyRequest) (connect.AnyResponse, error) { return anyResponse(tc.res), nil })
		is(t, tc.name, tc.call(), tc.want)
		f.hook(tc.procedure, nil)
	}
	// Refusals of the server pass through.
	for name, err := range map[string]error{
		"ListVaults":     second(f.refuse("/symbolon.v1.SharingService/ListVaults", func() (any, error) { return s.ListVaults(ctx) })),
		"ListOrgInvites": second(f.refuse("/symbolon.v1.SharingService/ListOrgInvites", func() (any, error) { return s.ListOrgInvites(ctx, v) })),
		"GetVaultEnvelopes": second(f.refuse("/symbolon.v1.SharingService/GetVaultEnvelopes", func() (any, error) {
			return s.GetVaultEnvelopes(ctx, v, 0)
		})),
		"PutVaultEnvelope": second(f.refuse("/symbolon.v1.SharingService/PutVaultEnvelope", func() (any, error) {
			return s.PutVaultEnvelope(ctx, v, v, 0, []byte{1})
		})),
	} {
		is(t, name, err, sync.ErrForbidden)
	}
}

// refuse runs fn while the procedure answers PermissionDenied.
func (f *fake) refuse(procedure string, fn func() (any, error)) (any, error) {
	f.hook(procedure, func(connect.AnyRequest) (connect.AnyResponse, error) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("refused"))
	})
	defer f.hook(procedure, nil)
	return fn()
}
