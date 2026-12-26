package api

import (
	"context"
	"errors"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/server/internal/auth"
	"github.com/WayneNani/symbolon/server/internal/store"
)

type accountServer struct{ *server }

func logAppend(e *symbolonv1.LogAppend) store.LogAppend {
	return store.LogAppend{Seq: int64Of(e.GetSeq()), PrevHash: optHash(e.GetPrevHash()), EntryHash: e.GetEntryHash(), Entry: e.GetEntry()}
}

// headBound converts the head that a vault-log entry names (nil: none; validated by the contract).
func headBound(h *symbolonv1.HeadBinding) *store.HeadBound {
	if h == nil {
		return nil
	}
	if h.Seq == nil {
		return &store.HeadBound{Seq: -1}
	}
	return &store.HeadBound{Seq: int64Of(h.GetSeq()), Hash: h.GetHash()}
}

func logEntries(entries []store.LogEntry) []*symbolonv1.LogEntry {
	out := make([]*symbolonv1.LogEntry, len(entries))
	for i, e := range entries {
		out[i] = &symbolonv1.LogEntry{Seq: uint64Of(e.Seq), PrevHash: e.PrevHash, EntryHash: e.EntryHash, Entry: e.Entry}
	}
	return out
}

func envelopes(in []store.Envelope) []*symbolonv1.Envelope {
	out := make([]*symbolonv1.Envelope, len(in))
	for i, e := range in {
		out[i] = &symbolonv1.Envelope{EnvelopeId: e.ID[:], Recipient: e.Recipient, Payload: e.Payload, Cursor: uint64Of(e.Cursor)}
		if e.LogSeq != nil {
			v := uint64Of(*e.LogSeq)
			out[i].LogSeq = &v
		}
	}
	return out
}

func (a accountServer) AppendAccountLogEntry(ctx context.Context, req *connect.Request[symbolonv1.AppendAccountLogEntryRequest]) (*connect.Response[symbolonv1.AppendAccountLogEntryResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	if err := a.st.AppendLog(ctx, id, "account", id.Account, logAppend(req.Msg.GetEntry())); err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.AppendAccountLogEntryResponse{}), nil
}

func (a accountServer) GetAccountLog(ctx context.Context, req *connect.Request[symbolonv1.GetAccountLogRequest]) (*connect.Response[symbolonv1.GetAccountLogResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	entries, more, err := a.st.GetLog(ctx, id, "account", id.Account, int64Of(req.Msg.GetFromSeq()), pageSize(req.Msg.GetPageSize(), 64))
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.GetAccountLogResponse{Entries: logEntries(entries), HasMore: more}), nil
}

func (a accountServer) PutEnvelope(ctx context.Context, req *connect.Request[symbolonv1.PutEnvelopeRequest]) (*connect.Response[symbolonv1.PutEnvelopeResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	m := req.Msg
	e := store.Envelope{ID: id16(m.GetEnvelopeId()), Recipient: m.GetRecipient(), Payload: m.GetPayload()}
	e.LogSeq = optInt64(m.LogSeq)
	cursor, err := a.st.PutEnvelope(ctx, id, e)
	if err != nil {
		return nil, toConnect(ctx, alreadyExists(err))
	}
	return connect.NewResponse(&symbolonv1.PutEnvelopeResponse{Cursor: uint64Of(cursor)}), nil
}

func (a accountServer) GetEnvelopes(ctx context.Context, req *connect.Request[symbolonv1.GetEnvelopesRequest]) (*connect.Response[symbolonv1.GetEnvelopesResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	m := req.Msg
	out, more, err := a.st.GetEnvelopes(ctx, id, m.GetRecipient(), int64Of(m.GetAfterCursor()), pageSize(m.GetPageSize(), 16))
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.GetEnvelopesResponse{Envelopes: envelopes(out), HasMore: more}), nil
}

func (a accountServer) FetchRecoveryMaterial(ctx context.Context, req *connect.Request[symbolonv1.FetchRecoveryMaterialRequest]) (*connect.Response[symbolonv1.FetchRecoveryMaterialResponse], error) {
	m := req.Msg
	r, err := a.st.Recovery(ctx, m.GetHandle(), int64Of(m.GetFromSeq()), pageSize(m.GetPageSize(), 256))
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.FetchRecoveryMaterialResponse{
		AccountId: r.Account[:], Entries: logEntries(r.Entries), HasMore: r.More, Envelopes: envelopes(r.Envelopes)}), nil
}

func (a accountServer) PutGossip(ctx context.Context, req *connect.Request[symbolonv1.PutGossipRequest]) (*connect.Response[symbolonv1.PutGossipResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	if err := a.st.PutGossip(ctx, id, store.Gossip{Authority: id16(req.Msg.GetAuthorityId()), Record: req.Msg.GetRecord()}); err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.PutGossipResponse{}), nil
}

func (a accountServer) GetGossip(ctx context.Context, req *connect.Request[symbolonv1.GetGossipRequest]) (*connect.Response[symbolonv1.GetGossipResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	m := req.Msg
	out, more, err := a.st.GetGossip(ctx, id, id16(m.GetAfterAuthorityId()), pageSize(m.GetPageSize(), 16))
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	res := &symbolonv1.GetGossipResponse{HasMore: more}
	for _, g := range out {
		res.Records = append(res.Records, &symbolonv1.Gossip{AuthorityId: g.Authority[:], Record: g.Record})
	}
	return connect.NewResponse(res), nil
}

type vaultServer struct{ *server }

// vaultAccess returns the caller's identity after checking that the vault is visible to it; a missing or invisible
// vault is PermissionDenied (the caller cannot tell which).
func (v vaultServer) vaultAccess(ctx context.Context, vault store.ID) (store.Identity, error) {
	id, err := identity(ctx)
	if err != nil {
		return id, err
	}
	if _, err := v.st.VaultRole(ctx, id, vault); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return id, store.ErrForbidden
		}
		return id, err
	}
	return id, nil
}

func (v vaultServer) CreateVault(ctx context.Context, req *connect.Request[symbolonv1.CreateVaultRequest]) (*connect.Response[symbolonv1.CreateVaultResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	if err := v.st.CreateVault(ctx, id, id16(req.Msg.GetVaultId())); err != nil {
		return nil, toConnect(ctx, alreadyExists(err))
	}
	return connect.NewResponse(&symbolonv1.CreateVaultResponse{}), nil
}

func (v vaultServer) AppendVaultLogEntry(ctx context.Context, req *connect.Request[symbolonv1.AppendVaultLogEntryRequest]) (*connect.Response[symbolonv1.AppendVaultLogEntryResponse], error) {
	vault := id16(req.Msg.GetVaultId())
	id, err := v.vaultAccess(ctx, vault)
	if err == nil {
		e := logAppend(req.Msg.GetEntry())
		e.Bound = headBound(req.Msg.GetHead())
		err = v.st.AppendLog(ctx, id, "vault", vault, e)
	}
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.AppendVaultLogEntryResponse{}), nil
}

func (v vaultServer) GetVaultLog(ctx context.Context, req *connect.Request[symbolonv1.GetVaultLogRequest]) (*connect.Response[symbolonv1.GetVaultLogResponse], error) {
	m := req.Msg
	vault := id16(m.GetVaultId())
	id, err := v.vaultAccess(ctx, vault)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	entries, more, err := v.st.GetLog(ctx, id, "vault", vault, int64Of(m.GetFromSeq()), pageSize(m.GetPageSize(), 64))
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.GetVaultLogResponse{Entries: logEntries(entries), HasMore: more}), nil
}

func (v vaultServer) PutHead(ctx context.Context, req *connect.Request[symbolonv1.PutHeadRequest]) (*connect.Response[symbolonv1.PutHeadResponse], error) {
	m := req.Msg
	vault := id16(m.GetVaultId())
	id, err := v.vaultAccess(ctx, vault)
	if err == nil {
		err = v.st.PutHead(ctx, id, vault, store.Head{Seq: int64Of(m.GetSeq()), PrevHash: optHash(m.GetPrevHash()),
			HeadHash: m.GetHeadHash(), Head: m.GetHead(), LogSeq: int64Of(m.GetLogSeq())})
	}
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.PutHeadResponse{}), nil
}

func (v vaultServer) GetHeads(ctx context.Context, req *connect.Request[symbolonv1.GetHeadsRequest]) (*connect.Response[symbolonv1.GetHeadsResponse], error) {
	m := req.Msg
	vault := id16(m.GetVaultId())
	id, err := v.vaultAccess(ctx, vault)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	heads, more, err := v.st.GetHeads(ctx, id, vault, int64Of(m.GetFromSeq()), pageSize(m.GetPageSize(), 64))
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	res := &symbolonv1.GetHeadsResponse{HasMore: more}
	for _, h := range heads {
		res.Heads = append(res.Heads, &symbolonv1.Head{Seq: uint64Of(h.Seq), PrevHash: h.PrevHash, HeadHash: h.HeadHash, Head: h.Head})
	}
	return connect.NewResponse(res), nil
}

func (v vaultServer) PutItemBlobs(ctx context.Context, req *connect.Request[symbolonv1.PutItemBlobsRequest]) (*connect.Response[symbolonv1.PutItemBlobsResponse], error) {
	m := req.Msg
	vault := id16(m.GetVaultId())
	id, err := v.vaultAccess(ctx, vault)
	if err == nil {
		blobs := make([]store.ItemBlob, len(m.GetBlobs()))
		for i, b := range m.GetBlobs() {
			blobs[i] = store.ItemBlob{ItemRef: store.ItemRef{Item: id16(b.GetItemId()), Rev: int64Of(b.GetRev())}, Blob: b.GetBlob()}
		}
		err = v.st.PutItemBlobs(ctx, id, vault, v.items, blobs...)
	}
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.PutItemBlobsResponse{}), nil
}

// quotaFull is ResourceExhausted with the detail StorageQuotaExceeded (spec/04 IQ-1), which tells a full quota from a
// rate limit.
func quotaFull(text string, account bool) error {
	ce := connect.NewError(connect.CodeResourceExhausted, errors.New(text))
	if d, err := connect.NewErrorDetail(&symbolonv1.StorageQuotaExceeded{Account: account}); err == nil {
		ce.AddDetail(d)
	}
	return ce
}

func (v vaultServer) GetItemBlobs(ctx context.Context, req *connect.Request[symbolonv1.GetItemBlobsRequest]) (*connect.Response[symbolonv1.GetItemBlobsResponse], error) {
	m := req.Msg
	vault := id16(m.GetVaultId())
	id, err := v.vaultAccess(ctx, vault)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	refs := make([]store.ItemRef, len(m.GetRefs()))
	for i, r := range m.GetRefs() {
		refs[i] = store.ItemRef{Item: id16(r.GetItemId()), Rev: int64Of(r.GetRev()), Hash: r.GetBlobHash()}
	}
	blobs, err := v.st.GetItemBlobs(ctx, id, vault, refs)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	res := &symbolonv1.GetItemBlobsResponse{}
	for _, b := range blobs {
		res.Blobs = append(res.Blobs, &symbolonv1.ItemBlob{ItemId: b.Item[:], Rev: uint64Of(b.Rev), Blob: b.Blob})
	}
	return connect.NewResponse(res), nil
}

type pairingServer struct{ *server }

// OpenPairingWindow opens the pairing window of the caller's account (PR-11).
func (p pairingServer) OpenPairingWindow(ctx context.Context, _ *connect.Request[symbolonv1.OpenPairingWindowRequest]) (*connect.Response[symbolonv1.OpenPairingWindowResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	expires, err := p.st.OpenPairingWindow(ctx, id)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.OpenPairingWindowResponse{ExpiresAt: ts(expires)}), nil
}

func (p pairingServer) CreatePairing(ctx context.Context, req *connect.Request[symbolonv1.CreatePairingRequest]) (*connect.Response[symbolonv1.CreatePairingResponse], error) {
	m := req.Msg
	poll := random(auth.TokenSize)
	expires, err := p.st.CreatePairing(ctx, id16(m.GetPairingId()), id16(m.GetAccountId()), m.GetRequest(), auth.PollHash(poll))
	if err != nil {
		return nil, toConnect(ctx, alreadyExists(err))
	}
	return connect.NewResponse(&symbolonv1.CreatePairingResponse{PollToken: poll, ExpiresAt: ts(expires)}), nil
}

func (p pairingServer) request(ctx context.Context, kind string, rid []byte) ([]byte, error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	return p.st.RendezvousRequest(ctx, id, kind, id16(rid))
}

func (p pairingServer) complete(ctx context.Context, kind string, rid, response []byte) error {
	id, err := identity(ctx)
	if err != nil {
		return err
	}
	return p.st.CompleteRendezvous(ctx, id, kind, id16(rid), response)
}

func (p pairingServer) GetPairingRequest(ctx context.Context, req *connect.Request[symbolonv1.GetPairingRequestRequest]) (*connect.Response[symbolonv1.GetPairingRequestResponse], error) {
	r, err := p.request(ctx, store.Pairing, req.Msg.GetPairingId())
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.GetPairingRequestResponse{Request: r}), nil
}

func (p pairingServer) CompletePairing(ctx context.Context, req *connect.Request[symbolonv1.CompletePairingRequest]) (*connect.Response[symbolonv1.CompletePairingResponse], error) {
	if err := p.complete(ctx, store.Pairing, req.Msg.GetPairingId(), req.Msg.GetResponse()); err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.CompletePairingResponse{}), nil
}

func (p pairingServer) TakePairingResponse(ctx context.Context, req *connect.Request[symbolonv1.TakePairingResponseRequest]) (*connect.Response[symbolonv1.TakePairingResponseResponse], error) {
	ready, response, err := p.st.TakeRendezvousResponse(ctx, nil, store.Pairing, id16(req.Msg.GetPairingId()), auth.PollHash(req.Msg.GetPollToken()))
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.TakePairingResponseResponse{Ready: ready, Response: response}), nil
}

func (p pairingServer) CreateConfirmation(ctx context.Context, req *connect.Request[symbolonv1.CreateConfirmationRequest]) (*connect.Response[symbolonv1.CreateConfirmationResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	poll := random(auth.TokenSize)
	expires, err := p.st.CreateConfirmation(ctx, id, id16(req.Msg.GetConfirmationId()), req.Msg.GetRequest(), auth.PollHash(poll))
	if err != nil {
		return nil, toConnect(ctx, alreadyExists(err))
	}
	return connect.NewResponse(&symbolonv1.CreateConfirmationResponse{PollToken: poll, ExpiresAt: ts(expires)}), nil
}

func (p pairingServer) GetConfirmationRequest(ctx context.Context, req *connect.Request[symbolonv1.GetConfirmationRequestRequest]) (*connect.Response[symbolonv1.GetConfirmationRequestResponse], error) {
	r, err := p.request(ctx, store.Confirmation, req.Msg.GetConfirmationId())
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.GetConfirmationRequestResponse{Request: r}), nil
}

func (p pairingServer) CompleteConfirmation(ctx context.Context, req *connect.Request[symbolonv1.CompleteConfirmationRequest]) (*connect.Response[symbolonv1.CompleteConfirmationResponse], error) {
	if err := p.complete(ctx, store.Confirmation, req.Msg.GetConfirmationId(), req.Msg.GetResponse()); err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.CompleteConfirmationResponse{}), nil
}

func (p pairingServer) TakeConfirmationResponse(ctx context.Context, req *connect.Request[symbolonv1.TakeConfirmationResponseRequest]) (*connect.Response[symbolonv1.TakeConfirmationResponseResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	ready, response, err := p.st.TakeRendezvousResponse(ctx, &id, store.Confirmation, id16(req.Msg.GetConfirmationId()), auth.PollHash(req.Msg.GetPollToken()))
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.TakeConfirmationResponseResponse{Ready: ready, Response: response}), nil
}
