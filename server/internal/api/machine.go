package api

import (
	"context"
	"errors"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/server/internal/auth"
	"github.com/WayneNani/symbolon/server/internal/store"
)

// machineServer implements MachineService (spec/05 §10 MA-1…MA-6).
type machineServer struct{ *server }

// OpenMachineWindow opens the machine window of the caller's account (MA-7).
func (m machineServer) OpenMachineWindow(ctx context.Context, _ *connect.Request[symbolonv1.OpenMachineWindowRequest]) (*connect.Response[symbolonv1.OpenMachineWindowResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	expires, err := m.st.OpenMachineWindow(ctx, id)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.OpenMachineWindowResponse{ExpiresAt: ts(expires)}), nil
}

func (m machineServer) CreateMachineRequest(ctx context.Context, req *connect.Request[symbolonv1.CreateMachineRequestRequest]) (*connect.Response[symbolonv1.CreateMachineRequestResponse], error) {
	r := req.Msg
	poll := random(auth.TokenSize)
	expires, err := m.st.CreateMachineRequest(ctx, id16(r.GetMachineId()), id16(r.GetAccountId()), r.GetRequest(), auth.PollHash(poll))
	if err != nil {
		return nil, toConnect(ctx, alreadyExists(err))
	}
	return connect.NewResponse(&symbolonv1.CreateMachineRequestResponse{PollToken: poll, ExpiresAt: ts(expires)}), nil
}

func (m machineServer) ListMachineRequests(ctx context.Context, _ *connect.Request[symbolonv1.ListMachineRequestsRequest]) (*connect.Response[symbolonv1.ListMachineRequestsResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	list, err := m.st.ListMachineRequests(ctx, id)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	res := &symbolonv1.ListMachineRequestsResponse{}
	for _, r := range list {
		res.Requests = append(res.Requests, &symbolonv1.MachineRequest{MachineId: r.ID[:], Request: r.Request})
	}
	return connect.NewResponse(res), nil
}

func (m machineServer) CompleteMachineRequest(ctx context.Context, req *connect.Request[symbolonv1.CompleteMachineRequestRequest]) (*connect.Response[symbolonv1.CompleteMachineRequestResponse], error) {
	id, err := identity(ctx)
	if err == nil {
		err = m.st.CompleteRendezvous(ctx, id, store.MachineRequestKind, id16(req.Msg.GetMachineId()), req.Msg.GetResponse())
	}
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.CompleteMachineRequestResponse{}), nil
}

func (m machineServer) TakeMachineResponse(ctx context.Context, req *connect.Request[symbolonv1.TakeMachineResponseRequest]) (*connect.Response[symbolonv1.TakeMachineResponseResponse], error) {
	ready, response, err := m.st.TakeRendezvousResponse(ctx, nil, store.MachineRequestKind, id16(req.Msg.GetMachineId()),
		auth.PollHash(req.Msg.GetPollToken()))
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.TakeMachineResponseResponse{Ready: ready, Response: response}), nil
}

func (m machineServer) RegisterMachine(ctx context.Context, req *connect.Request[symbolonv1.RegisterMachineRequest]) (*connect.Response[symbolonv1.RegisterMachineResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	bundle, err := crypto.ParseBundle(req.Msg.GetBundle())
	if err != nil {
		return nil, invalid("invalid bundle")
	}
	kid := bundle.Kid()
	if err := m.st.RegisterMachine(ctx, id, id16(req.Msg.GetMachineId()), kid[:], req.Msg.GetBundle()); err != nil {
		return nil, toConnect(ctx, alreadyExists(err))
	}
	return connect.NewResponse(&symbolonv1.RegisterMachineResponse{Kid: kid[:]}), nil
}

func (m machineServer) ListMachines(ctx context.Context, req *connect.Request[symbolonv1.ListMachinesRequest]) (*connect.Response[symbolonv1.ListMachinesResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	list, more, err := m.st.ListMachines(ctx, id, id16(req.Msg.GetAfterMachineId()), pageSize(req.Msg.GetPageSize(), 16))
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	res := &symbolonv1.ListMachinesResponse{HasMore: more}
	for _, x := range list {
		res.Machines = append(res.Machines, &symbolonv1.Machine{MachineId: x.ID[:], Bundle: x.Bundle, Revoked: x.Revoked})
	}
	return connect.NewResponse(res), nil
}

func (m machineServer) RevokeMachine(ctx context.Context, req *connect.Request[symbolonv1.RevokeMachineRequest]) (*connect.Response[symbolonv1.RevokeMachineResponse], error) {
	id, err := identity(ctx)
	if err == nil {
		err = m.st.RevokeMachine(ctx, id, id16(req.Msg.GetMachineId()))
	}
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.RevokeMachineResponse{}), nil
}

func (m machineServer) GrantMachine(ctx context.Context, req *connect.Request[symbolonv1.GrantMachineRequest]) (*connect.Response[symbolonv1.GrantMachineResponse], error) {
	vault := id16(req.Msg.GetVaultId())
	id, err := vaultServer(m).vaultAccess(ctx, vault)
	if err == nil {
		err = m.st.GrantMachine(ctx, id, vault, id16(req.Msg.GetMachineId()))
	}
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.GrantMachineResponse{}), nil
}

func (m machineServer) PutMachineEnvelope(ctx context.Context, req *connect.Request[symbolonv1.PutMachineEnvelopeRequest]) (*connect.Response[symbolonv1.PutMachineEnvelopeResponse], error) {
	r := req.Msg
	vault := id16(r.GetVaultId())
	id, err := vaultServer(m).vaultAccess(ctx, vault)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	cursor, err := m.st.PutMachineEnvelope(ctx, id, vault, id16(r.GetMachineId()), store.MachineEnvelope{
		ID: id16(r.GetEnvelopeId()), LogSeq: int64Of(r.GetLogSeq()), Payload: r.GetPayload()})
	if err != nil {
		return nil, toConnect(ctx, machineEnvelopeErr(err))
	}
	return connect.NewResponse(&symbolonv1.PutMachineEnvelopeResponse{Cursor: uint64Of(cursor)}), nil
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
func (m machineServer) BeginMachineSignIn(ctx context.Context, req *connect.Request[symbolonv1.BeginMachineSignInRequest]) (*connect.Response[symbolonv1.BeginMachineSignInResponse], error) {
	token, c, err := m.sealChallenge(ctx, auth.Challenge{Kind: auth.KindMachine,
		Account: id16(req.Msg.GetAccountId()), Subject: id16(req.Msg.GetMachineId())})
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.BeginMachineSignInResponse{ChallengeId: token, Challenge: c.Tag,
		ExpiresAt: ts(c.Expires())}), nil
}

func (m machineServer) FinishMachineSignIn(ctx context.Context, req *connect.Request[symbolonv1.FinishMachineSignInRequest]) (*connect.Response[symbolonv1.FinishMachineSignInResponse], error) {
	r := req.Msg
	if _, err := crypto.ParseSessionPublicKey(r.GetSessionKey()); err != nil {
		return nil, invalid("invalid session key")
	}
	c, err := m.openChallenge(ctx, auth.KindMachine, r.GetChallengeId())
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	account, machine := store.ID(c.Account), store.ID(c.Subject)
	stored, err := m.st.SigninMachine(ctx, account, machine)
	if err != nil {
		return nil, toConnect(ctx, signInErr(err))
	}
	bundle, err := crypto.ParseBundle(stored)
	if err != nil {
		return nil, toConnect(ctx, err) // stored bundles were validated at registration
	}
	msg := auth.SignInMessage(m.origin, account[:], machine[:], c.Tag, r.GetSessionKey())
	if err := auth.VerifySignIn(bundle, msg, r.GetSignature()); err != nil {
		return nil, toConnect(ctx, errSignIn)
	}
	if err := m.useChallenge(ctx, c); err != nil {
		return nil, toConnect(ctx, err)
	}
	token, hash := auth.NewToken()
	expires, err := m.st.CreateMachineSession(ctx, account, machine, hash, r.GetSessionKey(), m.ttl)
	if err != nil { // the account may have been disabled since the challenge
		return nil, toConnect(ctx, signInErr(err))
	}
	return connect.NewResponse(&symbolonv1.FinishMachineSignInResponse{SessionToken: token, ExpiresAt: ts(expires)}), nil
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

func (m machineServer) ListMachineGrants(ctx context.Context, _ *connect.Request[symbolonv1.ListMachineGrantsRequest]) (*connect.Response[symbolonv1.ListMachineGrantsResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	vaults, err := m.st.ListMachineGrants(ctx, id)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	res := &symbolonv1.ListMachineGrantsResponse{}
	for _, v := range vaults {
		res.VaultIds = append(res.VaultIds, v[:])
	}
	return connect.NewResponse(res), nil
}

func (m machineServer) GetMachineEnvelopes(ctx context.Context, req *connect.Request[symbolonv1.GetMachineEnvelopesRequest]) (*connect.Response[symbolonv1.GetMachineEnvelopesResponse], error) {
	r := req.Msg
	vault := id16(r.GetVaultId())
	id, err := m.machineAccess(ctx, vault)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	list, more, err := m.st.GetMachineEnvelopes(ctx, id, vault, int64Of(r.GetAfterCursor()), pageSize(r.GetPageSize(), 16))
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	res := &symbolonv1.GetMachineEnvelopesResponse{HasMore: more}
	for _, e := range list {
		res.Envelopes = append(res.Envelopes, &symbolonv1.MachineEnvelope{EnvelopeId: e.ID[:], LogSeq: uint64Of(e.LogSeq),
			Payload: e.Payload, Cursor: uint64Of(e.Cursor)})
	}
	return connect.NewResponse(res), nil
}

func (m machineServer) GetOwnerLog(ctx context.Context, req *connect.Request[symbolonv1.GetOwnerLogRequest]) (*connect.Response[symbolonv1.GetOwnerLogResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	entries, more, err := m.st.GetLog(ctx, id, "account", id.Account, int64Of(req.Msg.GetFromSeq()), pageSize(req.Msg.GetPageSize(), 64))
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.GetOwnerLogResponse{Entries: logEntries(entries), HasMore: more}), nil
}

func (m machineServer) GetGrantedVaultLog(ctx context.Context, req *connect.Request[symbolonv1.GetGrantedVaultLogRequest]) (*connect.Response[symbolonv1.GetGrantedVaultLogResponse], error) {
	r := req.Msg
	vault := id16(r.GetVaultId())
	id, err := m.machineAccess(ctx, vault)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	entries, more, err := m.st.GetLog(ctx, id, "vault", vault, int64Of(r.GetFromSeq()), pageSize(r.GetPageSize(), 64))
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.GetGrantedVaultLogResponse{Entries: logEntries(entries), HasMore: more}), nil
}

func (m machineServer) GetGrantedHeads(ctx context.Context, req *connect.Request[symbolonv1.GetGrantedHeadsRequest]) (*connect.Response[symbolonv1.GetGrantedHeadsResponse], error) {
	r := req.Msg
	vault := id16(r.GetVaultId())
	id, err := m.machineAccess(ctx, vault)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	heads, more, err := m.st.GetHeads(ctx, id, vault, int64Of(r.GetFromSeq()), pageSize(r.GetPageSize(), 64))
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	res := &symbolonv1.GetGrantedHeadsResponse{HasMore: more}
	for _, h := range heads {
		res.Heads = append(res.Heads, &symbolonv1.Head{Seq: uint64Of(h.Seq), PrevHash: h.PrevHash, HeadHash: h.HeadHash, Head: h.Head})
	}
	return connect.NewResponse(res), nil
}

func (m machineServer) GetGrantedItemBlobs(ctx context.Context, req *connect.Request[symbolonv1.GetGrantedItemBlobsRequest]) (*connect.Response[symbolonv1.GetGrantedItemBlobsResponse], error) {
	r := req.Msg
	vault := id16(r.GetVaultId())
	id, err := m.machineAccess(ctx, vault)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	refs := make([]store.ItemRef, len(r.GetRefs()))
	for i, x := range r.GetRefs() {
		refs[i] = store.ItemRef{Item: id16(x.GetItemId()), Rev: int64Of(x.GetRev()), Hash: x.GetBlobHash()}
	}
	blobs, err := m.st.GetItemBlobs(ctx, id, vault, refs)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	res := &symbolonv1.GetGrantedItemBlobsResponse{}
	for _, b := range blobs {
		res.Blobs = append(res.Blobs, &symbolonv1.ItemBlob{ItemId: b.Item[:], Rev: uint64Of(b.Rev), Blob: b.Blob})
	}
	return connect.NewResponse(res), nil
}
