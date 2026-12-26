package api

import (
	"context"
	"errors"
	"strings"
	"testing"

	"connectrpc.com/connect"

	v1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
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

// TestErrorMapper: a failed call returns no response, and a message of its own instead of the cause.
func TestErrorMapper(t *testing.T) {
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
		res, err := errorMapper().WrapUnary(func(context.Context, connect.AnyRequest) (connect.AnyResponse, error) {
			return connect.NewResponse(&v1.GetHeadsResponse{HasMore: true}), tc.err
		})(ctx, connect.NewRequest(&v1.GetHeadsRequest{}))
		if res != nil || !errors.As(err, &ce) || ce.Code() != tc.want || strings.Contains(ce.Message(), "boom") {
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
			_, err := ac.PutAccessRequest(ctx, &v1.PutAccessRequestRequest{})
			return err
		},
		"ListAccessRequests": func() error {
			_, err := ac.ListAccessRequests(ctx, &v1.ListAccessRequestsRequest{})
			return err
		},
		"ListOwnAccessRequests": func() error {
			_, err := ac.ListOwnAccessRequests(ctx, &v1.ListOwnAccessRequestsRequest{})
			return err
		},
		"DeleteAccessRequest": func() error {
			_, err := ac.DeleteAccessRequest(ctx, &v1.DeleteAccessRequestRequest{})
			return err
		},
		"CreateAgentRequest": func() error {
			_, err := ag.CreateAgentRequest(ctx, &v1.CreateAgentRequestRequest{})
			return err
		},
		"GetAgentDecision": func() error {
			_, err := ag.GetAgentDecision(ctx, &v1.GetAgentDecisionRequest{})
			return err
		},
		"ListAgentRequests": func() error {
			_, err := ag.ListAgentRequests(ctx, &v1.ListAgentRequestsRequest{})
			return err
		},
		"PutAgentDecision": func() error {
			_, err := ag.PutAgentDecision(ctx, &v1.PutAgentDecisionRequest{})
			return err
		},
		"CreateEmergencySetup": func() error {
			_, err := em.CreateEmergencySetup(ctx, &v1.CreateEmergencySetupRequest{})
			return err
		},
		"DeleteEmergencySetup": func() error {
			_, err := em.DeleteEmergencySetup(ctx, &v1.DeleteEmergencySetupRequest{})
			return err
		},
		"ListEmergencyShares": func() error {
			_, err := em.ListEmergencyShares(ctx, &v1.ListEmergencySharesRequest{})
			return err
		},
		"CreateEmergencyRequest": func() error {
			_, err := em.CreateEmergencyRequest(ctx, &v1.CreateEmergencyRequestRequest{})
			return err
		},
		"ListEmergencyRequests": func() error {
			_, err := em.ListEmergencyRequests(ctx, &v1.ListEmergencyRequestsRequest{})
			return err
		},
		"VetoEmergencyRequest": func() error {
			_, err := em.VetoEmergencyRequest(ctx, &v1.VetoEmergencyRequestRequest{})
			return err
		},
		"PutEmergencyRelease": func() error {
			_, err := em.PutEmergencyRelease(ctx, &v1.PutEmergencyReleaseRequest{})
			return err
		},
		"ListEmergencyReleases": func() error {
			_, err := em.ListEmergencyReleases(ctx, &v1.ListEmergencyReleasesRequest{})
			return err
		},
		"AppendAccountLogEntry": func() error {
			_, err := acct.AppendAccountLogEntry(ctx, &v1.AppendAccountLogEntryRequest{})
			return err
		},
		"GetAccountLog": func() error { _, err := acct.GetAccountLog(ctx, &v1.GetAccountLogRequest{}); return err },
		"PutEnvelope":   func() error { _, err := acct.PutEnvelope(ctx, &v1.PutEnvelopeRequest{}); return err },
		"GetEnvelopes":  func() error { _, err := acct.GetEnvelopes(ctx, &v1.GetEnvelopesRequest{}); return err },
		"PutGossip":     func() error { _, err := acct.PutGossip(ctx, &v1.PutGossipRequest{}); return err },
		"GetGossip":     func() error { _, err := acct.GetGossip(ctx, &v1.GetGossipRequest{}); return err },
		"CreateVault":   func() error { _, err := vault.CreateVault(ctx, &v1.CreateVaultRequest{}); return err },
		"AppendVaultLogEntry": func() error {
			_, err := vault.AppendVaultLogEntry(ctx, &v1.AppendVaultLogEntryRequest{})
			return err
		},
		"GetVaultLog":        func() error { _, err := vault.GetVaultLog(ctx, &v1.GetVaultLogRequest{}); return err },
		"PutHead":            func() error { _, err := vault.PutHead(ctx, &v1.PutHeadRequest{}); return err },
		"GetHeads":           func() error { _, err := vault.GetHeads(ctx, &v1.GetHeadsRequest{}); return err },
		"PutItemBlobs":       func() error { _, err := vault.PutItemBlobs(ctx, &v1.PutItemBlobsRequest{}); return err },
		"GetItemBlobs":       func() error { _, err := vault.GetItemBlobs(ctx, &v1.GetItemBlobsRequest{}); return err },
		"GetPairingRequest":  func() error { _, err := pair.GetPairingRequest(ctx, &v1.GetPairingRequestRequest{}); return err },
		"CompletePairing":    func() error { _, err := pair.CompletePairing(ctx, &v1.CompletePairingRequest{}); return err },
		"CreateConfirmation": func() error { _, err := pair.CreateConfirmation(ctx, &v1.CreateConfirmationRequest{}); return err },
		"GetConfirmationRequest": func() error {
			_, err := pair.GetConfirmationRequest(ctx, &v1.GetConfirmationRequestRequest{})
			return err
		},
		"CompleteConfirmation": func() error {
			_, err := pair.CompleteConfirmation(ctx, &v1.CompleteConfirmationRequest{})
			return err
		},
		"TakeConfirmationResponse": func() error {
			_, err := pair.TakeConfirmationResponse(ctx, &v1.TakeConfirmationResponseRequest{})
			return err
		},
		"OpenMachineWindow": func() error {
			_, err := mach.OpenMachineWindow(ctx, &v1.OpenMachineWindowRequest{})
			return err
		},
		"ListMachineRequests": func() error {
			_, err := mach.ListMachineRequests(ctx, &v1.ListMachineRequestsRequest{})
			return err
		},
		"CompleteMachineRequest": func() error {
			_, err := mach.CompleteMachineRequest(ctx, &v1.CompleteMachineRequestRequest{})
			return err
		},
		"RegisterMachine":    func() error { _, err := mach.RegisterMachine(ctx, &v1.RegisterMachineRequest{}); return err },
		"ListMachines":       func() error { _, err := mach.ListMachines(ctx, &v1.ListMachinesRequest{}); return err },
		"RevokeMachine":      func() error { _, err := mach.RevokeMachine(ctx, &v1.RevokeMachineRequest{}); return err },
		"GrantMachine":       func() error { _, err := mach.GrantMachine(ctx, &v1.GrantMachineRequest{}); return err },
		"PutMachineEnvelope": func() error { _, err := mach.PutMachineEnvelope(ctx, &v1.PutMachineEnvelopeRequest{}); return err },
		"ListMachineGrants":  func() error { _, err := mach.ListMachineGrants(ctx, &v1.ListMachineGrantsRequest{}); return err },
		"GetMachineEnvelopes": func() error {
			_, err := mach.GetMachineEnvelopes(ctx, &v1.GetMachineEnvelopesRequest{})
			return err
		},
		"GetOwnerLog":        func() error { _, err := mach.GetOwnerLog(ctx, &v1.GetOwnerLogRequest{}); return err },
		"GetGrantedVaultLog": func() error { _, err := mach.GetGrantedVaultLog(ctx, &v1.GetGrantedVaultLogRequest{}); return err },
		"GetGrantedHeads":    func() error { _, err := mach.GetGrantedHeads(ctx, &v1.GetGrantedHeadsRequest{}); return err },
		"GetGrantedItemBlobs": func() error {
			_, err := mach.GetGrantedItemBlobs(ctx, &v1.GetGrantedItemBlobsRequest{})
			return err
		},
		"GetPeerAccountLog": func() error { _, err := share.GetPeerAccountLog(ctx, &v1.GetPeerAccountLogRequest{}); return err },
		"ListVaults":        func() error { _, err := share.ListVaults(ctx, &v1.ListVaultsRequest{}); return err },
		"ListOrgs":          func() error { _, err := share.ListOrgs(ctx, &v1.ListOrgsRequest{}); return err },
		"ListVaultMembers":  func() error { _, err := share.ListVaultMembers(ctx, &v1.ListVaultMembersRequest{}); return err },
		"SetVaultMember":    func() error { _, err := share.SetVaultMember(ctx, &v1.SetVaultMemberRequest{}); return err },
		"PutVaultEnvelope":  func() error { _, err := share.PutVaultEnvelope(ctx, &v1.PutVaultEnvelopeRequest{}); return err },
		"GetVaultEnvelopes": func() error { _, err := share.GetVaultEnvelopes(ctx, &v1.GetVaultEnvelopesRequest{}); return err },
		"CreateOrg":         func() error { _, err := share.CreateOrg(ctx, &v1.CreateOrgRequest{}); return err },
		"AppendOrgLogEntry": func() error { _, err := share.AppendOrgLogEntry(ctx, &v1.AppendOrgLogEntryRequest{}); return err },
		"GetOrgLog":         func() error { _, err := share.GetOrgLog(ctx, &v1.GetOrgLogRequest{}); return err },
		"SetOrgMember":      func() error { _, err := share.SetOrgMember(ctx, &v1.SetOrgMemberRequest{}); return err },
		"CreateOrgInvite":   func() error { _, err := share.CreateOrgInvite(ctx, &v1.CreateOrgInviteRequest{}); return err },
		"RedeemOrgInvite":   func() error { _, err := share.RedeemOrgInvite(ctx, &v1.RedeemOrgInviteRequest{}); return err },
		"ListOrgInvites":    func() error { _, err := share.ListOrgInvites(ctx, &v1.ListOrgInvitesRequest{}); return err },
		"BeginWebAuthnRegistration": func() error {
			_, err := au.BeginWebAuthnRegistration(ctx, &v1.BeginWebAuthnRegistrationRequest{})
			return err
		},
		"FinishWebAuthnRegistration": func() error {
			_, err := au.FinishWebAuthnRegistration(ctx, &v1.FinishWebAuthnRegistrationRequest{})
			return err
		},
		"RegisterAuthority": func() error { _, err := au.RegisterAuthority(ctx, &v1.RegisterAuthorityRequest{}); return err },
		"RevokeAuthority":   func() error { _, err := au.RevokeAuthority(ctx, &v1.RevokeAuthorityRequest{}); return err },
		"ListAuthorities":   func() error { _, err := au.ListAuthorities(ctx, &v1.ListAuthoritiesRequest{}); return err },
		"RevokeCredential":  func() error { _, err := au.RevokeCredential(ctx, &v1.RevokeCredentialRequest{}); return err },
		"CreateShareLink":   func() error { _, err := links.CreateShareLink(ctx, &v1.CreateShareLinkRequest{}); return err },
		"ListShareLinks":    func() error { _, err := links.ListShareLinks(ctx, &v1.ListShareLinksRequest{}); return err },
		"RevokeShareLink":   func() error { _, err := links.RevokeShareLink(ctx, &v1.RevokeShareLinkRequest{}); return err },
		"CreateRequestLink": func() error {
			_, err := rlinks.CreateRequestLink(ctx, &v1.CreateRequestLinkRequest{})
			return err
		},
		"ListRequestLinks": func() error { _, err := rlinks.ListRequestLinks(ctx, &v1.ListRequestLinksRequest{}); return err },
		"GetRequestInbox":  func() error { _, err := rlinks.GetRequestInbox(ctx, &v1.GetRequestInboxRequest{}); return err },
		"DeleteRequestSubmission": func() error {
			_, err := rlinks.DeleteRequestSubmission(ctx, &v1.DeleteRequestSubmissionRequest{})
			return err
		},
		"RevokeRequestLink": func() error {
			_, err := rlinks.RevokeRequestLink(ctx, &v1.RevokeRequestLinkRequest{})
			return err
		},
		"PutOrgProposal":    func() error { _, err := relay.PutOrgProposal(ctx, &v1.PutOrgProposalRequest{}); return err },
		"PutOrgApproval":    func() error { _, err := relay.PutOrgApproval(ctx, &v1.PutOrgApprovalRequest{}); return err },
		"ListOrgProposals":  func() error { _, err := relay.ListOrgProposals(ctx, &v1.ListOrgProposalsRequest{}); return err },
		"DeleteOrgProposal": func() error { _, err := relay.DeleteOrgProposal(ctx, &v1.DeleteOrgProposalRequest{}); return err },
		"BeginAccountDeletion": func() error {
			_, err := priv.BeginAccountDeletion(ctx, &v1.BeginAccountDeletionRequest{})
			return err
		},
		"DeleteAccount":     func() error { _, err := priv.DeleteAccount(ctx, &v1.DeleteAccountRequest{}); return err },
		"ExportAccountData": func() error { _, err := priv.ExportAccountData(ctx, &v1.ExportAccountDataRequest{}); return err },
		"GetVaultAudit":     func() error { _, err := priv.GetVaultAudit(ctx, &v1.GetVaultAuditRequest{}); return err },
		"GetPushConfig":     func() error { _, err := pu.GetPushConfig(ctx, &v1.GetPushConfigRequest{}); return err },
		"RegisterPush":      func() error { _, err := pu.RegisterPush(ctx, &v1.RegisterPushRequest{}); return err },
		"UnregisterPush":    func() error { _, err := pu.UnregisterPush(ctx, &v1.UnregisterPushRequest{}); return err },
	} {
		if err := call(); !errors.Is(err, errUnauthenticated) {
			t.Errorf("%s: %v, want errUnauthenticated", name, err)
		}
	}
}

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
