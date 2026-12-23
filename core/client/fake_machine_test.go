package client_test

import (
	"context"
	"errors"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// fakeMachines is the machine part of the fake (spec/05 §10): requests, registered machines, grants, envelopes
// and which sessions are machine sessions. Guarded by fake.mu.
type fakeMachines struct {
	requests  map[logs.ID]fakeRequest
	machines  map[logs.ID]fakeMachine
	grants    map[[2]logs.ID]bool // vault, machine
	envelopes map[[2]logs.ID][]*symbolonv1.MachineEnvelope
	sessions  map[logs.ID]bool // machine ids that signed in
	windows   map[logs.ID]bool // accounts whose machine window is open (MA-7)
	cursor    uint64
}

type fakeRequest struct {
	account  logs.ID
	request  []byte
	poll     []byte
	response []byte
}

type fakeMachine struct {
	account logs.ID
	bundle  *crypto.Bundle
	revoked bool
}

func newFakeMachines() fakeMachines {
	return fakeMachines{requests: map[logs.ID]fakeRequest{}, machines: map[logs.ID]fakeMachine{}, windows: map[logs.ID]bool{},
		grants: map[[2]logs.ID]bool{}, envelopes: map[[2]logs.ID][]*symbolonv1.MachineEnvelope{},
		sessions: map[logs.ID]bool{}}
}

var errDenied = connect.NewError(connect.CodePermissionDenied, errors.New("permission denied"))

// deviceSession returns the caller's session if it is not a machine session.
func (f *fake) deviceSession(ctx context.Context) (fakeSession, error) {
	s, err := session(ctx)
	if err != nil {
		return s, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.machines.sessions[s.authority] {
		return s, errDenied
	}
	return s, nil
}

// machineSession returns the caller's session if it is a machine session.
func (f *fake) machineSession(ctx context.Context) (fakeSession, error) {
	s, err := session(ctx)
	if err != nil {
		return s, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.machines.sessions[s.authority] {
		return s, errDenied
	}
	return s, nil
}

// granted checks a machine session's grant of a vault.
func (f *fake) granted(ctx context.Context, vault []byte) (fakeSession, error) {
	s, err := f.machineSession(ctx)
	if err != nil {
		return s, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.machines.grants[[2]logs.ID{id(vault), s.authority}] {
		return s, errDenied
	}
	return s, nil
}

func (f *fake) OpenMachineWindow(ctx context.Context, _ *connect.Request[symbolonv1.OpenMachineWindowRequest]) (*connect.Response[symbolonv1.OpenMachineWindowResponse], error) {
	s, err := f.deviceSession(ctx)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.machines.windows[s.account] = true
	return connect.NewResponse(&symbolonv1.OpenMachineWindowResponse{}), nil
}

func (f *fake) CreateMachineRequest(_ context.Context, req *connect.Request[symbolonv1.CreateMachineRequestRequest]) (*connect.Response[symbolonv1.CreateMachineRequestResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m := req.Msg
	if !f.machines.windows[id(m.GetAccountId())] {
		return nil, errDenied
	}
	poll := random(32)
	f.machines.requests[id(m.GetMachineId())] = fakeRequest{account: id(m.GetAccountId()), request: m.GetRequest(), poll: poll}
	return connect.NewResponse(&symbolonv1.CreateMachineRequestResponse{PollToken: poll}), nil
}

func (f *fake) ListMachineRequests(ctx context.Context, _ *connect.Request[symbolonv1.ListMachineRequestsRequest]) (*connect.Response[symbolonv1.ListMachineRequestsResponse], error) {
	s, err := f.deviceSession(ctx)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	res := &symbolonv1.ListMachineRequestsResponse{}
	for mid, r := range f.machines.requests {
		if r.account == s.account && r.response == nil {
			res.Requests = append(res.Requests, &symbolonv1.MachineRequest{MachineId: append([]byte{}, mid[:]...), Request: r.request})
		}
	}
	return connect.NewResponse(res), nil
}

func (f *fake) CompleteMachineRequest(ctx context.Context, req *connect.Request[symbolonv1.CompleteMachineRequestRequest]) (*connect.Response[symbolonv1.CompleteMachineRequestResponse], error) {
	s, err := f.deviceSession(ctx)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	mid := id(req.Msg.GetMachineId())
	r, found := f.machines.requests[mid]
	if !found || r.account != s.account || r.response != nil {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("not found"))
	}
	r.response = req.Msg.GetResponse()
	f.machines.requests[mid] = r
	return connect.NewResponse(&symbolonv1.CompleteMachineRequestResponse{}), nil
}

func (f *fake) TakeMachineResponse(_ context.Context, req *connect.Request[symbolonv1.TakeMachineResponseRequest]) (*connect.Response[symbolonv1.TakeMachineResponseResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	mid := id(req.Msg.GetMachineId())
	r, found := f.machines.requests[mid]
	if !found || string(r.poll) != string(req.Msg.GetPollToken()) {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("not found"))
	}
	if r.response == nil {
		return connect.NewResponse(&symbolonv1.TakeMachineResponseResponse{}), nil
	}
	delete(f.machines.requests, mid)
	return connect.NewResponse(&symbolonv1.TakeMachineResponseResponse{Ready: true, Response: r.response}), nil
}

func (f *fake) RegisterMachine(ctx context.Context, req *connect.Request[symbolonv1.RegisterMachineRequest]) (*connect.Response[symbolonv1.RegisterMachineResponse], error) {
	s, err := f.deviceSession(ctx)
	if err != nil {
		return nil, err
	}
	b, err := crypto.ParseBundle(req.Msg.GetBundle())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.machines.machines[id(req.Msg.GetMachineId())] = fakeMachine{account: s.account, bundle: b}
	kid := b.Kid()
	return connect.NewResponse(&symbolonv1.RegisterMachineResponse{Kid: kid[:]}), nil
}

func (f *fake) ListMachines(ctx context.Context, req *connect.Request[symbolonv1.ListMachinesRequest]) (*connect.Response[symbolonv1.ListMachinesResponse], error) {
	s, err := f.deviceSession(ctx)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var all []*symbolonv1.Machine
	for mid, m := range f.machines.machines {
		if m.account == s.account && string(mid[:]) > string(req.Msg.GetAfterMachineId()) {
			all = append(all, &symbolonv1.Machine{MachineId: append([]byte{}, mid[:]...), Bundle: m.bundle.Bytes(), Revoked: m.revoked})
		}
	}
	for i := range all { // sort by id
		for j := i + 1; j < len(all); j++ {
			if string(all[j].GetMachineId()) < string(all[i].GetMachineId()) {
				all[i], all[j] = all[j], all[i]
			}
		}
	}
	res := &symbolonv1.ListMachinesResponse{}
	if len(all) > f.page {
		all, res.HasMore = all[:f.page], true
	}
	res.Machines = all
	return connect.NewResponse(res), nil
}

func (f *fake) RevokeMachine(ctx context.Context, req *connect.Request[symbolonv1.RevokeMachineRequest]) (*connect.Response[symbolonv1.RevokeMachineResponse], error) {
	s, err := f.deviceSession(ctx)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	mid := id(req.Msg.GetMachineId())
	m, found := f.machines.machines[mid]
	if !found || m.account != s.account {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("not found"))
	}
	m.revoked = true
	f.machines.machines[mid] = m
	for h, fs := range f.sessions {
		if fs.authority == mid {
			delete(f.sessions, h)
		}
	}
	return connect.NewResponse(&symbolonv1.RevokeMachineResponse{}), nil
}

func (f *fake) GrantMachine(ctx context.Context, req *connect.Request[symbolonv1.GrantMachineRequest]) (*connect.Response[symbolonv1.GrantMachineResponse], error) {
	if _, err := f.deviceSession(ctx); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.machines.grants[[2]logs.ID{id(req.Msg.GetVaultId()), id(req.Msg.GetMachineId())}] = true
	return connect.NewResponse(&symbolonv1.GrantMachineResponse{}), nil
}

func (f *fake) PutMachineEnvelope(ctx context.Context, req *connect.Request[symbolonv1.PutMachineEnvelopeRequest]) (*connect.Response[symbolonv1.PutMachineEnvelopeResponse], error) {
	if _, err := f.deviceSession(ctx); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	m := req.Msg
	k := [2]logs.ID{id(m.GetVaultId()), id(m.GetMachineId())}
	if !f.machines.grants[k] {
		return nil, errDenied
	}
	f.machines.cursor++
	f.machines.envelopes[k] = append(f.machines.envelopes[k], &symbolonv1.MachineEnvelope{EnvelopeId: m.GetEnvelopeId(),
		LogSeq: m.GetLogSeq(), Payload: m.GetPayload(), Cursor: f.machines.cursor})
	return connect.NewResponse(&symbolonv1.PutMachineEnvelopeResponse{Cursor: f.machines.cursor}), nil
}

func (f *fake) BeginMachineSignIn(_ context.Context, req *connect.Request[symbolonv1.BeginMachineSignInRequest]) (*connect.Response[symbolonv1.BeginMachineSignInResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cid, value := random(16), random(32)
	f.challenges[string(cid)] = challenge{account: id(req.Msg.GetAccountId()), authority: id(req.Msg.GetMachineId()), value: value}
	return connect.NewResponse(&symbolonv1.BeginMachineSignInResponse{ChallengeId: cid, Challenge: value}), nil
}

func (f *fake) FinishMachineSignIn(_ context.Context, req *connect.Request[symbolonv1.FinishMachineSignInRequest]) (*connect.Response[symbolonv1.FinishMachineSignInResponse], error) {
	m := req.Msg
	f.mu.Lock()
	defer f.mu.Unlock()
	failed := connect.NewError(connect.CodeUnauthenticated, errors.New("sign-in failed"))
	c, found := f.challenges[string(m.GetChallengeId())]
	delete(f.challenges, string(m.GetChallengeId()))
	if !found {
		return nil, failed
	}
	mm, found := f.machines.machines[c.authority]
	if !found || mm.revoked || mm.account != c.account {
		return nil, failed
	}
	sig, err := crypto.ParseSignature(m.GetSignature())
	if err != nil {
		return nil, failed
	}
	if crypto.Verify(mm.bundle, "server-signin", signInMessage(f.origin, c.account[:], c.authority[:], c.value, m.GetSessionKey()), sig) != nil {
		return nil, failed
	}
	token, err := f.newSession(c.account, c.authority, m.GetSessionKey())
	if err != nil {
		return nil, err
	}
	f.machines.sessions[c.authority] = true
	return connect.NewResponse(&symbolonv1.FinishMachineSignInResponse{SessionToken: token,
		ExpiresAt: timestamppb.New(time.Now().Add(24 * time.Hour))}), nil
}

func (f *fake) ListMachineGrants(ctx context.Context, _ *connect.Request[symbolonv1.ListMachineGrantsRequest]) (*connect.Response[symbolonv1.ListMachineGrantsResponse], error) {
	s, err := f.machineSession(ctx)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	res := &symbolonv1.ListMachineGrantsResponse{}
	for k := range f.machines.grants {
		if k[1] == s.authority {
			res.VaultIds = append(res.VaultIds, append([]byte{}, k[0][:]...))
		}
	}
	return connect.NewResponse(res), nil
}

func (f *fake) GetMachineEnvelopes(ctx context.Context, req *connect.Request[symbolonv1.GetMachineEnvelopesRequest]) (*connect.Response[symbolonv1.GetMachineEnvelopesResponse], error) {
	s, err := f.granted(ctx, req.Msg.GetVaultId())
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	res := &symbolonv1.GetMachineEnvelopesResponse{}
	for _, e := range f.machines.envelopes[[2]logs.ID{id(req.Msg.GetVaultId()), s.authority}] {
		if e.GetCursor() <= req.Msg.GetAfterCursor() {
			continue
		}
		if len(res.Envelopes) == f.page {
			res.HasMore = true
			break
		}
		res.Envelopes = append(res.Envelopes, e)
	}
	return connect.NewResponse(res), nil
}

func (f *fake) GetOwnerLog(ctx context.Context, req *connect.Request[symbolonv1.GetOwnerLogRequest]) (*connect.Response[symbolonv1.GetOwnerLogResponse], error) {
	s, err := f.machineSession(ctx)
	if err != nil {
		return nil, err
	}
	raw, err := f.mem.Session(s.account).GetLog(ctx, logs.LogID{Kind: logs.KindAccount, ID: s.account}, req.Msg.GetFromSeq())
	if err != nil {
		return nil, codeOf(err)
	}
	entries, more := logEntries(raw, req.Msg.GetFromSeq(), f.pageSize())
	return connect.NewResponse(&symbolonv1.GetOwnerLogResponse{Entries: entries, HasMore: more}), nil
}

func (f *fake) GetGrantedVaultLog(ctx context.Context, req *connect.Request[symbolonv1.GetGrantedVaultLogRequest]) (*connect.Response[symbolonv1.GetGrantedVaultLogResponse], error) {
	s, err := f.granted(ctx, req.Msg.GetVaultId())
	if err != nil {
		return nil, err
	}
	raw, err := f.mem.Session(s.account).GetLog(ctx, logs.LogID{Kind: logs.KindVault, ID: id(req.Msg.GetVaultId())}, req.Msg.GetFromSeq())
	if err != nil {
		return nil, codeOf(err)
	}
	entries, more := logEntries(raw, req.Msg.GetFromSeq(), f.pageSize())
	return connect.NewResponse(&symbolonv1.GetGrantedVaultLogResponse{Entries: entries, HasMore: more}), nil
}

func (f *fake) GetGrantedHeads(ctx context.Context, req *connect.Request[symbolonv1.GetGrantedHeadsRequest]) (*connect.Response[symbolonv1.GetGrantedHeadsResponse], error) {
	s, err := f.granted(ctx, req.Msg.GetVaultId())
	if err != nil {
		return nil, err
	}
	raw, err := f.mem.Session(s.account).GetHeads(ctx, id(req.Msg.GetVaultId()), req.Msg.GetFromSeq())
	if err != nil {
		return nil, codeOf(err)
	}
	entries, more := logEntries(raw.Records, req.Msg.GetFromSeq(), f.pageSize())
	res := &symbolonv1.GetGrantedHeadsResponse{HasMore: more}
	for _, e := range entries {
		res.Heads = append(res.Heads, &symbolonv1.Head{Seq: e.GetSeq(), Head: e.GetEntry()})
	}
	return connect.NewResponse(res), nil
}

func (f *fake) GetGrantedItemBlobs(ctx context.Context, req *connect.Request[symbolonv1.GetGrantedItemBlobsRequest]) (*connect.Response[symbolonv1.GetGrantedItemBlobsResponse], error) {
	s, err := f.granted(ctx, req.Msg.GetVaultId())
	if err != nil {
		return nil, err
	}
	var refs []sync.BlobRef
	for _, r := range req.Msg.GetRefs() {
		refs = append(refs, sync.BlobRef{Item: id(r.GetItemId()), Rev: r.GetRev(), Hash: sync.Hash(r.GetBlobHash())})
	}
	got, err := f.mem.Session(s.account).GetBlobs(ctx, id(req.Msg.GetVaultId()), refs)
	if err != nil {
		return nil, codeOf(err)
	}
	res := &symbolonv1.GetGrantedItemBlobsResponse{}
	for _, b := range got {
		res.Blobs = append(res.Blobs, &symbolonv1.ItemBlob{ItemId: b.Item[:], Rev: b.Rev, Blob: b.Bytes})
	}
	return connect.NewResponse(res), nil
}
