package api_test

import (
	"context"
	"testing"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
)

// TestRule_MA4_MachineOfRemovedMember: a machine reads a vault only while its account is a member of it (spec/05 MA-4,
// §17 SV-9). An account that another admin removed from a vault it had created loses its machines' access with
// its own, in sessions that exist and in new ones; with a new membership, in any role, both come back.
func TestRule_MA4_MachineOfRemovedMember(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	owner, admin := e.signUp("owner"), e.signUp("admin")
	join(owner, admin, orgOf(owner))
	vault, kept := vaultOf(owner), vaultOf(owner)
	machine, keys := owner.registerMachine()
	for _, v := range [][]byte{vault[:], kept[:]} {
		must(owner.machine.GrantMachine(ctx, req(&symbolonv1.GrantMachineRequest{VaultId: v, MachineId: machine[:]})))
	}
	must(owner.machine.PutMachineEnvelope(ctx, req(&symbolonv1.PutMachineEnvelopeRequest{VaultId: vault[:],
		MachineId: machine[:], EnvelopeId: randBytes(16), Payload: []byte("tk")})))
	must(owner.vault.PutItemBlobs(ctx, req(&symbolonv1.PutItemBlobsRequest{VaultId: vault[:], Blobs: []*symbolonv1.ItemBlob{{ItemId: vault[:], Blob: []byte("b")}}})))
	setRole := func(by *client, role string) {
		t.Helper()
		who := owner
		if by == owner {
			who = admin
		}
		must(by.share.SetVaultMember(ctx, req(&symbolonv1.SetVaultMemberRequest{VaultId: vault[:], LogSeq: new(uint64(0)), AccountId: who.account[:], Role: role})))
	}
	old := must(owner.machineSignIn(machine, keys))

	check := func(what string, m *client, want connect.Code, grants int) {
		t.Helper()
		_, err := m.machine.GetGrantedVaultLog(ctx, req(&symbolonv1.GetGrantedVaultLogRequest{VaultId: vault[:]}))
		expect(t, what+": log", err, want)
		_, err = m.machine.GetGrantedHeads(ctx, req(&symbolonv1.GetGrantedHeadsRequest{VaultId: vault[:]}))
		expect(t, what+": heads", err, want)
		_, err = m.machine.GetGrantedItemBlobs(ctx, req(&symbolonv1.GetGrantedItemBlobsRequest{VaultId: vault[:],
			Refs: []*symbolonv1.ItemRef{{ItemId: vault[:], BlobHash: blobHash("b")}}}))
		expect(t, what+": blobs", err, want)
		_, err = m.machine.GetMachineEnvelopes(ctx, req(&symbolonv1.GetMachineEnvelopesRequest{VaultId: vault[:]}))
		expect(t, what+": envelopes", err, want)
		_, err = m.machine.GetGrantedVaultLog(ctx, req(&symbolonv1.GetGrantedVaultLogRequest{VaultId: kept[:]}))
		expect(t, what+": another vault", err, 0)
		if g := must(m.machine.ListMachineGrants(ctx, req(&symbolonv1.ListMachineGrantsRequest{}))); len(g.Msg.GetVaultIds()) != grants {
			t.Errorf("%s: %d grants, want %d", what, len(g.Msg.GetVaultIds()), grants)
		}
	}
	setRole(owner, "admin")
	check("member", old, 0, 2)
	setRole(admin, "")
	check("removed, session from before", old, connect.CodePermissionDenied, 1)
	check("removed, new session", must(owner.machineSignIn(machine, keys)), connect.CodePermissionDenied, 1)
	_, err := owner.vault.GetVaultLog(ctx, req(&symbolonv1.GetVaultLogRequest{VaultId: vault[:]}))
	expect(t, "the removed account itself", err, connect.CodePermissionDenied)
	setRole(admin, "read")
	check("reader", old, 0, 2)
}
