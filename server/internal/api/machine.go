package api

import (
	"context"
	"errors"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/server/internal/auth"
	"github.com/WayneNani/symbolon/server/internal/store"
)

// machineServer implements MachineService (spec/05 §10 MA-1…MA-6).
type machineServer struct{ *server }

// OpenMachineWindow opens the machine window of the caller's account (MA-7).
func (m machineServer) OpenMachineWindow(ctx context.Context, _ *symbolonv1.OpenMachineWindowRequest) (*symbolonv1.OpenMachineWindowResponse, error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	expires, err := m.st.OpenMachineWindow(ctx, id)
	if err != nil {
		return nil, err
	}
	return &symbolonv1.OpenMachineWindowResponse{ExpiresAt: ts(expires)}, nil
}

func (m machineServer) CreateMachineRequest(ctx context.Context, r *symbolonv1.CreateMachineRequestRequest) (*symbolonv1.CreateMachineRequestResponse, error) {
	poll := random(auth.TokenSize)
	expires, err := m.st.CreateMachineRequest(ctx, id16(r.GetMachineId()), id16(r.GetAccountId()), r.GetRequest(), auth.PollHash(poll))
	if err != nil {
		return nil, alreadyExists(err)
	}
	return &symbolonv1.CreateMachineRequestResponse{PollToken: poll, ExpiresAt: ts(expires)}, nil
}

func (m machineServer) ListMachineRequests(ctx context.Context, _ *symbolonv1.ListMachineRequestsRequest) (*symbolonv1.ListMachineRequestsResponse, error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	list, err := m.st.ListMachineRequests(ctx, id)
	if err != nil {
		return nil, err
	}
	res := &symbolonv1.ListMachineRequestsResponse{}
	for _, r := range list {
		res.Requests = append(res.Requests, &symbolonv1.MachineRequest{MachineId: r.ID[:], Request: r.Request})
	}
	return res, nil
}

func (m machineServer) CompleteMachineRequest(ctx context.Context, req *symbolonv1.CompleteMachineRequestRequest) (*symbolonv1.CompleteMachineRequestResponse, error) {
	id, err := identity(ctx)
	if err == nil {
		err = m.st.CompleteRendezvous(ctx, id, store.MachineRequestKind, id16(req.GetMachineId()), req.GetResponse())
	}
	return &symbolonv1.CompleteMachineRequestResponse{}, err
}

func (m machineServer) TakeMachineResponse(ctx context.Context, req *symbolonv1.TakeMachineResponseRequest) (*symbolonv1.TakeMachineResponseResponse, error) {
	ready, response, err := m.st.TakeRendezvousResponse(ctx, nil, store.MachineRequestKind, id16(req.GetMachineId()),
		auth.PollHash(req.GetPollToken()))
	if err != nil {
		return nil, err
	}
	return &symbolonv1.TakeMachineResponseResponse{Ready: ready, Response: response}, nil
}

func (m machineServer) RegisterMachine(ctx context.Context, req *symbolonv1.RegisterMachineRequest) (*symbolonv1.RegisterMachineResponse, error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	bundle, err := crypto.ParseBundle(req.GetBundle())
	if err != nil {
		return nil, invalid("invalid bundle")
	}
	kid := bundle.Kid()
	if err := m.st.RegisterMachine(ctx, id, id16(req.GetMachineId()), kid[:], req.GetBundle()); err != nil {
		return nil, alreadyExists(err)
	}
	return &symbolonv1.RegisterMachineResponse{Kid: kid[:]}, nil
}

func (m machineServer) ListMachines(ctx context.Context, req *symbolonv1.ListMachinesRequest) (*symbolonv1.ListMachinesResponse, error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	list, more, err := m.st.ListMachines(ctx, id, id16(req.GetAfterMachineId()), pageSize(req.GetPageSize(), 16))
	if err != nil {
		return nil, err
	}
	res := &symbolonv1.ListMachinesResponse{HasMore: more}
	for _, x := range list {
		res.Machines = append(res.Machines, &symbolonv1.Machine{MachineId: x.ID[:], Bundle: x.Bundle, Revoked: x.Revoked})
	}
	return res, nil
}

func (m machineServer) RevokeMachine(ctx context.Context, req *symbolonv1.RevokeMachineRequest) (*symbolonv1.RevokeMachineResponse, error) {
	id, err := identity(ctx)
	if err == nil {
		err = m.st.RevokeMachine(ctx, id, id16(req.GetMachineId()))
	}
	return &symbolonv1.RevokeMachineResponse{}, err
}

func (m machineServer) GrantMachine(ctx context.Context, req *symbolonv1.GrantMachineRequest) (*symbolonv1.GrantMachineResponse, error) {
	vault := id16(req.GetVaultId())
	id, err := vaultServer(m).vaultAccess(ctx, vault)
	if err == nil {
		err = m.st.GrantMachine(ctx, id, vault, id16(req.GetMachineId()))
	}
	return &symbolonv1.GrantMachineResponse{}, err
}

func (m machineServer) PutMachineEnvelope(ctx context.Context, r *symbolonv1.PutMachineEnvelopeRequest) (*symbolonv1.PutMachineEnvelopeResponse, error) {
	vault := id16(r.GetVaultId())
	id, err := vaultServer(m).vaultAccess(ctx, vault)
	if err != nil {
		return nil, err
	}
	cursor, err := m.st.PutMachineEnvelope(ctx, id, vault, id16(r.GetMachineId()), store.MachineEnvelope{
		ID: id16(r.GetEnvelopeId()), LogSeq: int64Of(r.GetLogSeq()), Payload: r.GetPayload()})
	if err != nil {
		return nil, machineEnvelopeErr(err)
	}
	return &symbolonv1.PutMachineEnvelopeResponse{Cursor: uint64Of(cursor)}, nil
}

// machineEnvelopeErr maps a taken envelope id to AlreadyExists and an envelope for a machine without a grant of
// the vault (foreign key) to PermissionDenied.
func machineEnvelopeErr(err error) error {
	if errors.Is(err, store.ErrInvalid) {
		return store.ErrForbidden
	}
	return alreadyExists(err)
}

// BeginMachineSignIn stores nothing: the challenge is a server token naming account and machine (SV-2a).
func (m machineServer) BeginMachineSignIn(ctx context.Context, req *symbolonv1.BeginMachineSignInRequest) (*symbolonv1.BeginMachineSignInResponse, error) {
	token, c, err := m.sealChallenge(ctx, auth.Challenge{Kind: auth.KindMachine,
		Account: id16(req.GetAccountId()), Subject: id16(req.GetMachineId())})
	if err != nil {
		return nil, err
	}
	return &symbolonv1.BeginMachineSignInResponse{ChallengeId: token, Challenge: c.Tag,
		ExpiresAt: ts(c.Expires())}, nil
}

func (m machineServer) FinishMachineSignIn(ctx context.Context, r *symbolonv1.FinishMachineSignInRequest) (*symbolonv1.FinishMachineSignInResponse, error) {
	if _, err := crypto.ParseSessionPublicKey(r.GetSessionKey()); err != nil {
		return nil, invalid("invalid session key")
	}
	c, err := m.openChallenge(ctx, auth.KindMachine, r.GetChallengeId())
	if err != nil {
		return nil, err
	}
	account, machine := store.ID(c.Account), store.ID(c.Subject)
	stored, err := m.st.SigninMachine(ctx, account, machine)
	if err != nil {
		return nil, signInErr(err)
	}
	bundle, err := crypto.ParseBundle(stored) // checked at registration: a failure is damage (Internal)
	if err != nil {
		return nil, err
	}
	msg := auth.SignInMessage(m.origin, account[:], machine[:], c.Tag, r.GetSessionKey())
	if err := auth.VerifySignIn(bundle, msg, r.GetSignature()); err != nil {
		return nil, errSignIn
	}
	if err := m.useChallenge(ctx, c); err != nil {
		return nil, err
	}
	token, hash := auth.NewToken()
	expires, err := m.st.CreateMachineSession(ctx, account, machine, hash, r.GetSessionKey(), m.ttl)
	if err != nil { // the account may have been disabled since the challenge
		return nil, signInErr(err)
	}
	return &symbolonv1.FinishMachineSignInResponse{SessionToken: token, ExpiresAt: ts(expires)}, nil
}

// machineAccess returns the machine's identity after checking that the vault is granted to it; anything else is
// PermissionDenied.
func (m machineServer) machineAccess(ctx context.Context, vault store.ID) (store.Identity, error) {
	id, err := identity(ctx)
	if err != nil {
		return id, err
	}
	granted, err := m.st.MachineVault(ctx, id, vault)
	if err != nil {
		return id, err
	}
	if !granted {
		return id, store.ErrForbidden
	}
	return id, nil
}

func (m machineServer) ListMachineGrants(ctx context.Context, _ *symbolonv1.ListMachineGrantsRequest) (*symbolonv1.ListMachineGrantsResponse, error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	vaults, err := m.st.ListMachineGrants(ctx, id)
	if err != nil {
		return nil, err
	}
	res := &symbolonv1.ListMachineGrantsResponse{}
	for _, v := range vaults {
		res.VaultIds = append(res.VaultIds, v[:])
	}
	return res, nil
}

func (m machineServer) GetMachineEnvelopes(ctx context.Context, r *symbolonv1.GetMachineEnvelopesRequest) (*symbolonv1.GetMachineEnvelopesResponse, error) {
	vault := id16(r.GetVaultId())
	id, err := m.machineAccess(ctx, vault)
	if err != nil {
		return nil, err
	}
	list, more, err := m.st.GetMachineEnvelopes(ctx, id, vault, int64Of(r.GetAfterCursor()), pageSize(r.GetPageSize(), 16))
	if err != nil {
		return nil, err
	}
	res := &symbolonv1.GetMachineEnvelopesResponse{HasMore: more}
	for _, e := range list {
		res.Envelopes = append(res.Envelopes, &symbolonv1.MachineEnvelope{EnvelopeId: e.ID[:], LogSeq: uint64Of(e.LogSeq),
			Payload: e.Payload, Cursor: uint64Of(e.Cursor)})
	}
	return res, nil
}

func (m machineServer) GetOwnerLog(ctx context.Context, req *symbolonv1.GetOwnerLogRequest) (*symbolonv1.GetOwnerLogResponse, error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	entries, more, err := m.logPage(ctx, id, "account", id.Account, req)
	return &symbolonv1.GetOwnerLogResponse{Entries: entries, HasMore: more}, err
}

func (m machineServer) GetGrantedVaultLog(ctx context.Context, r *symbolonv1.GetGrantedVaultLogRequest) (*symbolonv1.GetGrantedVaultLogResponse, error) {
	vault := id16(r.GetVaultId())
	id, err := m.machineAccess(ctx, vault)
	if err != nil {
		return nil, err
	}
	entries, more, err := m.logPage(ctx, id, "vault", vault, r)
	return &symbolonv1.GetGrantedVaultLogResponse{Entries: entries, HasMore: more}, err
}

func (m machineServer) GetGrantedHeads(ctx context.Context, r *symbolonv1.GetGrantedHeadsRequest) (*symbolonv1.GetGrantedHeadsResponse, error) {
	vault := id16(r.GetVaultId())
	id, err := m.machineAccess(ctx, vault)
	if err != nil {
		return nil, err
	}
	heads, more, err := m.headPage(ctx, id, vault, r)
	return &symbolonv1.GetGrantedHeadsResponse{Heads: heads, HasMore: more}, err
}

func (m machineServer) GetGrantedItemBlobs(ctx context.Context, r *symbolonv1.GetGrantedItemBlobsRequest) (*symbolonv1.GetGrantedItemBlobsResponse, error) {
	vault := id16(r.GetVaultId())
	id, err := m.machineAccess(ctx, vault)
	if err != nil {
		return nil, err
	}
	blobs, err := m.itemBlobs(ctx, id, vault, r.GetRefs())
	return &symbolonv1.GetGrantedItemBlobsResponse{Blobs: blobs}, err
}
