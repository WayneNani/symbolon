package api

import (
	"context"
	"errors"
	"testing"

	"connectrpc.com/connect"

	v1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/tlog"
	"github.com/WayneNani/symbolon/server/internal/store"
)

func TestConversions(t *testing.T) {
	if int64Of(1<<63) != 1<<63-1 || int64Of(5) != 5 {
		t.Error("int64Of")
	}
	if uint64Of(-1) != 0 || uint64Of(5) != 5 {
		t.Error("uint64Of")
	}
	if pageSize(0, 7) != 7 || pageSize(3, 7) != 3 {
		t.Error("pageSize")
	}
	if optHash(nil) != nil || optHash([]byte{1}) == nil {
		t.Error("optHash")
	}
}

func TestToConnect(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		err  error
		want connect.Code
	}{
		{errUnauthenticated, connect.CodeUnauthenticated},
		{store.ErrForbidden, connect.CodePermissionDenied},
		{store.ErrInvalid, connect.CodeInvalidArgument},
		{store.ErrRateLimited, connect.CodeResourceExhausted},
		{store.ErrIdPRefused, connect.CodePermissionDenied},
		{errors.New("boom"), connect.CodeInternal},
	} {
		var ce *connect.Error
		if !errors.As(toConnect(ctx, tc.err), &ce) || ce.Code() != tc.want {
			t.Errorf("%v: %v", tc.err, ce)
		}
	}
	if signInErr(errors.New("x")).Error() != "x" {
		t.Error("signInErr changed another error")
	}
	if _, err := identity(ctx); !errors.Is(err, errUnauthenticated) {
		t.Error("identity without session")
	}
}

func TestValidatorWrappers(t *testing.T) {
	v := newValidator().(validator)
	if v.WrapStreamingHandler(nil) != nil || v.WrapStreamingClient(nil) != nil {
		t.Error("streaming wrappers changed the function")
	}
	if err := v.check("not a message"); err == nil {
		t.Error("non-proto message accepted")
	}
}

// TestHandlersWithoutSession: the interceptor admits no anonymous caller to these methods; every handler still
// refuses on its own (defense in depth: a handler mounted without the interceptor leaks nothing). The server has
// no store, so a handler that reached the database would panic.
func TestHandlersWithoutSession(t *testing.T) {
	s := &server{}
	ctx := context.Background()
	acct, vault, pair, mach, share, au := accountServer{s}, vaultServer{s}, pairingServer{s}, machineServer{s}, sharingServer{s}, authServer{s}
	links, em, ac, rlinks := shareLinkServer{s}, emergencyServer{s}, accessServer{s}, requestLinkServer{s}
	relay, priv, pu, ag := orgRelayServer{s}, privacyServer{s}, pushServer{s}, agentServer{s}
	for name, call := range map[string]func() error{
		"PutAccessRequest": func() error {
			_, err := ac.PutAccessRequest(ctx, rq(&v1.PutAccessRequestRequest{}))
			return err
		},
		"ListAccessRequests": func() error {
			_, err := ac.ListAccessRequests(ctx, rq(&v1.ListAccessRequestsRequest{}))
			return err
		},
		"ListOwnAccessRequests": func() error {
			_, err := ac.ListOwnAccessRequests(ctx, rq(&v1.ListOwnAccessRequestsRequest{}))
			return err
		},
		"DeleteAccessRequest": func() error {
			_, err := ac.DeleteAccessRequest(ctx, rq(&v1.DeleteAccessRequestRequest{}))
			return err
		},
		"CreateAgentRequest": func() error {
			_, err := ag.CreateAgentRequest(ctx, rq(&v1.CreateAgentRequestRequest{}))
			return err
		},
		"GetAgentDecision": func() error {
			_, err := ag.GetAgentDecision(ctx, rq(&v1.GetAgentDecisionRequest{}))
			return err
		},
		"ListAgentRequests": func() error {
			_, err := ag.ListAgentRequests(ctx, rq(&v1.ListAgentRequestsRequest{}))
			return err
		},
		"PutAgentDecision": func() error {
			_, err := ag.PutAgentDecision(ctx, rq(&v1.PutAgentDecisionRequest{}))
			return err
		},
		"CreateEmergencySetup": func() error {
			_, err := em.CreateEmergencySetup(ctx, rq(&v1.CreateEmergencySetupRequest{}))
			return err
		},
		"DeleteEmergencySetup": func() error {
			_, err := em.DeleteEmergencySetup(ctx, rq(&v1.DeleteEmergencySetupRequest{}))
			return err
		},
		"ListEmergencyShares": func() error {
			_, err := em.ListEmergencyShares(ctx, rq(&v1.ListEmergencySharesRequest{}))
			return err
		},
		"CreateEmergencyRequest": func() error {
			_, err := em.CreateEmergencyRequest(ctx, rq(&v1.CreateEmergencyRequestRequest{}))
			return err
		},
		"ListEmergencyRequests": func() error {
			_, err := em.ListEmergencyRequests(ctx, rq(&v1.ListEmergencyRequestsRequest{}))
			return err
		},
		"VetoEmergencyRequest": func() error {
			_, err := em.VetoEmergencyRequest(ctx, rq(&v1.VetoEmergencyRequestRequest{}))
			return err
		},
		"PutEmergencyRelease": func() error {
			_, err := em.PutEmergencyRelease(ctx, rq(&v1.PutEmergencyReleaseRequest{}))
			return err
		},
		"ListEmergencyReleases": func() error {
			_, err := em.ListEmergencyReleases(ctx, rq(&v1.ListEmergencyReleasesRequest{}))
			return err
		},
		"AppendAccountLogEntry": func() error {
			_, err := acct.AppendAccountLogEntry(ctx, rq(&v1.AppendAccountLogEntryRequest{}))
			return err
		},
		"GetAccountLog": func() error { _, err := acct.GetAccountLog(ctx, rq(&v1.GetAccountLogRequest{})); return err },
		"PutEnvelope":   func() error { _, err := acct.PutEnvelope(ctx, rq(&v1.PutEnvelopeRequest{})); return err },
		"GetEnvelopes":  func() error { _, err := acct.GetEnvelopes(ctx, rq(&v1.GetEnvelopesRequest{})); return err },
		"PutGossip":     func() error { _, err := acct.PutGossip(ctx, rq(&v1.PutGossipRequest{})); return err },
		"GetGossip":     func() error { _, err := acct.GetGossip(ctx, rq(&v1.GetGossipRequest{})); return err },
		"CreateVault":   func() error { _, err := vault.CreateVault(ctx, rq(&v1.CreateVaultRequest{})); return err },
		"AppendVaultLogEntry": func() error {
			_, err := vault.AppendVaultLogEntry(ctx, rq(&v1.AppendVaultLogEntryRequest{}))
			return err
		},
		"GetVaultLog":        func() error { _, err := vault.GetVaultLog(ctx, rq(&v1.GetVaultLogRequest{})); return err },
		"PutHead":            func() error { _, err := vault.PutHead(ctx, rq(&v1.PutHeadRequest{})); return err },
		"GetHeads":           func() error { _, err := vault.GetHeads(ctx, rq(&v1.GetHeadsRequest{})); return err },
		"PutItemBlob":        func() error { _, err := vault.PutItemBlob(ctx, rq(&v1.PutItemBlobRequest{})); return err },
		"GetItemBlobs":       func() error { _, err := vault.GetItemBlobs(ctx, rq(&v1.GetItemBlobsRequest{})); return err },
		"GetPairingRequest":  func() error { _, err := pair.GetPairingRequest(ctx, rq(&v1.GetPairingRequestRequest{})); return err },
		"CompletePairing":    func() error { _, err := pair.CompletePairing(ctx, rq(&v1.CompletePairingRequest{})); return err },
		"CreateConfirmation": func() error { _, err := pair.CreateConfirmation(ctx, rq(&v1.CreateConfirmationRequest{})); return err },
		"GetConfirmationRequest": func() error {
			_, err := pair.GetConfirmationRequest(ctx, rq(&v1.GetConfirmationRequestRequest{}))
			return err
		},
		"CompleteConfirmation": func() error {
			_, err := pair.CompleteConfirmation(ctx, rq(&v1.CompleteConfirmationRequest{}))
			return err
		},
		"TakeConfirmationResponse": func() error {
			_, err := pair.TakeConfirmationResponse(ctx, rq(&v1.TakeConfirmationResponseRequest{}))
			return err
		},
		"OpenMachineWindow": func() error {
			_, err := mach.OpenMachineWindow(ctx, rq(&v1.OpenMachineWindowRequest{}))
			return err
		},
		"ListMachineRequests": func() error {
			_, err := mach.ListMachineRequests(ctx, rq(&v1.ListMachineRequestsRequest{}))
			return err
		},
		"CompleteMachineRequest": func() error {
			_, err := mach.CompleteMachineRequest(ctx, rq(&v1.CompleteMachineRequestRequest{}))
			return err
		},
		"RegisterMachine":    func() error { _, err := mach.RegisterMachine(ctx, rq(&v1.RegisterMachineRequest{})); return err },
		"ListMachines":       func() error { _, err := mach.ListMachines(ctx, rq(&v1.ListMachinesRequest{})); return err },
		"RevokeMachine":      func() error { _, err := mach.RevokeMachine(ctx, rq(&v1.RevokeMachineRequest{})); return err },
		"GrantMachine":       func() error { _, err := mach.GrantMachine(ctx, rq(&v1.GrantMachineRequest{})); return err },
		"PutMachineEnvelope": func() error { _, err := mach.PutMachineEnvelope(ctx, rq(&v1.PutMachineEnvelopeRequest{})); return err },
		"ListMachineGrants":  func() error { _, err := mach.ListMachineGrants(ctx, rq(&v1.ListMachineGrantsRequest{})); return err },
		"GetMachineEnvelopes": func() error {
			_, err := mach.GetMachineEnvelopes(ctx, rq(&v1.GetMachineEnvelopesRequest{}))
			return err
		},
		"GetOwnerLog":        func() error { _, err := mach.GetOwnerLog(ctx, rq(&v1.GetOwnerLogRequest{})); return err },
		"GetGrantedVaultLog": func() error { _, err := mach.GetGrantedVaultLog(ctx, rq(&v1.GetGrantedVaultLogRequest{})); return err },
		"GetGrantedHeads":    func() error { _, err := mach.GetGrantedHeads(ctx, rq(&v1.GetGrantedHeadsRequest{})); return err },
		"GetGrantedItemBlobs": func() error {
			_, err := mach.GetGrantedItemBlobs(ctx, rq(&v1.GetGrantedItemBlobsRequest{}))
			return err
		},
		"GetPeerAccountLog": func() error { _, err := share.GetPeerAccountLog(ctx, rq(&v1.GetPeerAccountLogRequest{})); return err },
		"ListVaults":        func() error { _, err := share.ListVaults(ctx, rq(&v1.ListVaultsRequest{})); return err },
		"ListOrgs":          func() error { _, err := share.ListOrgs(ctx, rq(&v1.ListOrgsRequest{})); return err },
		"ListVaultMembers":  func() error { _, err := share.ListVaultMembers(ctx, rq(&v1.ListVaultMembersRequest{})); return err },
		"SetVaultMember":    func() error { _, err := share.SetVaultMember(ctx, rq(&v1.SetVaultMemberRequest{})); return err },
		"PutVaultEnvelope":  func() error { _, err := share.PutVaultEnvelope(ctx, rq(&v1.PutVaultEnvelopeRequest{})); return err },
		"GetVaultEnvelopes": func() error { _, err := share.GetVaultEnvelopes(ctx, rq(&v1.GetVaultEnvelopesRequest{})); return err },
		"CreateOrg":         func() error { _, err := share.CreateOrg(ctx, rq(&v1.CreateOrgRequest{})); return err },
		"AppendOrgLogEntry": func() error { _, err := share.AppendOrgLogEntry(ctx, rq(&v1.AppendOrgLogEntryRequest{})); return err },
		"GetOrgLog":         func() error { _, err := share.GetOrgLog(ctx, rq(&v1.GetOrgLogRequest{})); return err },
		"SetOrgMember":      func() error { _, err := share.SetOrgMember(ctx, rq(&v1.SetOrgMemberRequest{})); return err },
		"CreateOrgInvite":   func() error { _, err := share.CreateOrgInvite(ctx, rq(&v1.CreateOrgInviteRequest{})); return err },
		"RedeemOrgInvite":   func() error { _, err := share.RedeemOrgInvite(ctx, rq(&v1.RedeemOrgInviteRequest{})); return err },
		"ListOrgInvites":    func() error { _, err := share.ListOrgInvites(ctx, rq(&v1.ListOrgInvitesRequest{})); return err },
		"BeginWebAuthnRegistration": func() error {
			_, err := au.BeginWebAuthnRegistration(ctx, rq(&v1.BeginWebAuthnRegistrationRequest{}))
			return err
		},
		"FinishWebAuthnRegistration": func() error {
			_, err := au.FinishWebAuthnRegistration(ctx, rq(&v1.FinishWebAuthnRegistrationRequest{}))
			return err
		},
		"RegisterAuthority": func() error { _, err := au.RegisterAuthority(ctx, rq(&v1.RegisterAuthorityRequest{})); return err },
		"RevokeAuthority":   func() error { _, err := au.RevokeAuthority(ctx, rq(&v1.RevokeAuthorityRequest{})); return err },
		"ListAuthorities":   func() error { _, err := au.ListAuthorities(ctx, rq(&v1.ListAuthoritiesRequest{})); return err },
		"RevokeCredential":  func() error { _, err := au.RevokeCredential(ctx, rq(&v1.RevokeCredentialRequest{})); return err },
		"CreateShareLink":   func() error { _, err := links.CreateShareLink(ctx, rq(&v1.CreateShareLinkRequest{})); return err },
		"ListShareLinks":    func() error { _, err := links.ListShareLinks(ctx, rq(&v1.ListShareLinksRequest{})); return err },
		"RevokeShareLink":   func() error { _, err := links.RevokeShareLink(ctx, rq(&v1.RevokeShareLinkRequest{})); return err },
		"CreateRequestLink": func() error {
			_, err := rlinks.CreateRequestLink(ctx, rq(&v1.CreateRequestLinkRequest{}))
			return err
		},
		"ListRequestLinks": func() error { _, err := rlinks.ListRequestLinks(ctx, rq(&v1.ListRequestLinksRequest{})); return err },
		"GetRequestInbox":  func() error { _, err := rlinks.GetRequestInbox(ctx, rq(&v1.GetRequestInboxRequest{})); return err },
		"DeleteRequestSubmission": func() error {
			_, err := rlinks.DeleteRequestSubmission(ctx, rq(&v1.DeleteRequestSubmissionRequest{}))
			return err
		},
		"RevokeRequestLink": func() error {
			_, err := rlinks.RevokeRequestLink(ctx, rq(&v1.RevokeRequestLinkRequest{}))
			return err
		},
		"PutOrgProposal":    func() error { _, err := relay.PutOrgProposal(ctx, rq(&v1.PutOrgProposalRequest{})); return err },
		"PutOrgApproval":    func() error { _, err := relay.PutOrgApproval(ctx, rq(&v1.PutOrgApprovalRequest{})); return err },
		"ListOrgProposals":  func() error { _, err := relay.ListOrgProposals(ctx, rq(&v1.ListOrgProposalsRequest{})); return err },
		"DeleteOrgProposal": func() error { _, err := relay.DeleteOrgProposal(ctx, rq(&v1.DeleteOrgProposalRequest{})); return err },
		"BeginAccountDeletion": func() error {
			_, err := priv.BeginAccountDeletion(ctx, rq(&v1.BeginAccountDeletionRequest{}))
			return err
		},
		"DeleteAccount":     func() error { _, err := priv.DeleteAccount(ctx, rq(&v1.DeleteAccountRequest{})); return err },
		"ExportAccountData": func() error { _, err := priv.ExportAccountData(ctx, rq(&v1.ExportAccountDataRequest{})); return err },
		"GetVaultAudit":     func() error { _, err := priv.GetVaultAudit(ctx, rq(&v1.GetVaultAuditRequest{})); return err },
		"GetPushConfig":     func() error { _, err := pu.GetPushConfig(ctx, rq(&v1.GetPushConfigRequest{})); return err },
		"RegisterPush":      func() error { _, err := pu.RegisterPush(ctx, rq(&v1.RegisterPushRequest{})); return err },
		"UnregisterPush":    func() error { _, err := pu.UnregisterPush(ctx, rq(&v1.UnregisterPushRequest{})); return err },
	} {
		if got := connect.CodeOf(call()); got != connect.CodeUnauthenticated {
			t.Errorf("%s: code %v, want unauthenticated", name, got)
		}
	}
}

func rq[T any](m *T) *connect.Request[T] { return connect.NewRequest(m) }

// TestIdField: only a singular bytes field named org_id or vault_id scopes a request for the IdP gate (spec/24
// IP-14); other kinds and lists are ignored.
func TestIdField(t *testing.T) {
	m := &v1.GetOrgIdPResponse{SubjectBound: true, LinkedVaultIds: [][]byte{make([]byte, 16)}}
	r := m.ProtoReflect()
	f := r.Descriptor().Fields()
	if idField(r, f.ByName("subject_bound")) != (store.ID{}) || idField(r, f.ByName("linked_vault_ids")) != (store.ID{}) ||
		idField(r, nil) != (store.ID{}) {
		t.Fatal("non-id field scoped a request")
	}
	org, vault := scope(&v1.LinkVaultOrgRequest{OrgId: []byte{1}, VaultId: []byte{2}})
	if org[0] != 1 || vault[0] != 2 {
		t.Fatal(org, vault)
	}
}

// TestTreeCache (TL-12): the tree cache reads the database's leaf hashes only for leaves it lacks, serves smaller
// sizes from what it holds, rebuilds once when its root does not match the database's head (a restored database)
// and fails when the leaves still do not produce it.
func TestTreeCache(t *testing.T) {
	ctx := context.Background()
	hashes := func(n int, salt byte) [][]byte {
		var out [][]byte
		for i := range n {
			h := tlog.LeafHash([]byte{salt, byte(i)})
			out = append(out, h[:])
		}
		return out
	}
	root := func(raw [][]byte, n int) tlog.Hash {
		hs := make([]tlog.Hash, n)
		for i := range hs {
			copy(hs[i][:], raw[i])
		}
		return tlog.Root(hs)
	}
	db := hashes(9, 1)
	var reads [][2]int64
	var fail error
	c := &treeCache{leaves: func(_ context.Context, from, upto int64) ([][]byte, error) {
		reads = append(reads, [2]int64{from, upto})
		return db[from:upto], fail
	}}
	proof := func(size, from, to uint64, r tlog.Hash) ([]tlog.Hash, error) {
		var p []tlog.Hash
		err := c.with(ctx, size, r, func(t *tlog.Tree) error {
			var perr error
			p, perr = t.ConsistencyProof(from, to)
			return perr
		})
		return p, err
	}
	p, err := proof(5, 2, 5, root(db, 5))
	if err != nil || len(reads) != 1 || reads[0] != [2]int64{0, 5} {
		t.Fatalf("first proof: %v, reads %v", err, reads)
	}
	if err := tlog.VerifyConsistency(2, 5, root(db, 2), root(db, 5), p); err != nil {
		t.Fatal(err)
	}
	for _, size := range []uint64{5, 3} { // the same and a smaller size (another request extended the cache)
		if _, err := proof(size, 1, size, root(db, int(size))); err != nil || len(reads) != 1 {
			t.Fatalf("size %d: %v, reads %v", size, err, reads)
		}
	}
	if _, err := proof(9, 5, 9, root(db, 9)); err != nil || len(reads) != 2 || reads[1] != [2]int64{5, 9} {
		t.Fatalf("grown tree: %v, reads %v", err, reads)
	}
	// A restored database with other leaves: rebuilt from the first leaf.
	db = hashes(9, 2)
	if _, err := proof(4, 1, 4, root(db, 4)); err != nil || len(reads) != 3 || reads[2] != [2]int64{0, 4} {
		t.Fatalf("restored database: %v, reads %v", err, reads)
	}
	// Leaves that do not produce the head, and failing reads.
	if _, err := proof(4, 1, 4, tlog.Hash{1}); !errors.Is(err, errTreeMismatch) {
		t.Fatalf("mismatch: %v", err)
	}
	fail = errors.New("boom")
	if _, err := proof(4, 1, 4, tlog.Hash{1}); !errors.Is(err, fail) {
		t.Fatalf("failing read on the rebuild: %v", err)
	}
	c = &treeCache{leaves: c.leaves}
	if _, err := proof(4, 1, 4, root(db, 4)); !errors.Is(err, fail) {
		t.Fatalf("failing read: %v", err)
	}
	// A read that returns fewer leaves than the head counts does not reach its size.
	c = &treeCache{leaves: func(_ context.Context, from, upto int64) ([][]byte, error) { return db[from : upto-1], nil }}
	if _, err := proof(4, 1, 4, root(db, 4)); !errors.Is(err, errTreeMismatch) {
		t.Fatalf("short read: %v", err)
	}
}

// TestTreeCacheProofsVerify (TL-12, spec/20 §5.1): the server's proofs and roots, built in its tree cache as the
// database grows leaf by leaf, pass the client's verification at every size up to 130 for every pair of sizes; and a
// root the cache serves for a co-signature is the client's root of that prefix.
func TestTreeCacheProofsVerify(t *testing.T) {
	ctx := context.Background()
	const leaves = 130
	var db [][]byte
	var hs []tlog.Hash
	for i := range leaves {
		h := tlog.LeafHash([]byte{byte(i), byte(i >> 8), 0x77})
		db, hs = append(db, h[:]), append(hs, h)
	}
	c := &treeCache{leaves: func(_ context.Context, from, upto int64) ([][]byte, error) { return db[from:upto], nil }}
	for size := uint64(1); size <= leaves; size++ {
		rootN := tlog.Root(hs[:size]) // the client's view of the head
		err := c.with(ctx, size, rootN, func(tr *tlog.Tree) error {
			for to := uint64(1); to <= size; to++ {
				rootTo := tlog.Root(hs[:to])
				if r, err := tr.Root(to); err != nil || r != rootTo {
					t.Fatalf("root at %d of %d: %v", to, size, err)
				}
				for from := uint64(1); from <= to; from++ {
					p, err := tr.ConsistencyProof(from, to)
					if err != nil {
						t.Fatal(err)
					}
					if err := tlog.VerifyConsistency(from, to, tlog.Root(hs[:from]), rootTo, p); err != nil {
						t.Fatalf("%d → %d at size %d: %v", from, to, size, err)
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

// TestConsistencyProofBounds: the handler refuses from = 0 and from > to before it reads the database (the request's
// validation refuses from = 0 as well).
func TestConsistencyProofBounds(t *testing.T) {
	s := transparencyServer{&server{}}
	for _, r := range []*v1.GetConsistencyProofRequest{{From: 0, To: 1}, {From: 3, To: 2}} {
		if _, err := s.GetConsistencyProof(context.Background(), connect.NewRequest(r)); !errors.Is(err, errBadTree) {
			t.Errorf("%+v: %v", r, err)
		}
	}
}
