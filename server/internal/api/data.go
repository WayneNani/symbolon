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

// page is a request for one page of a log or of the heads of a vault.
type page interface {
	GetFromSeq() uint64
	GetPageSize() int32
}

// logPage, headPage and itemBlobs read for a caller whose access the handler has checked.
func (s *server) logPage(ctx context.Context, id store.Identity, kind string, log store.ID, p page) ([]*symbolonv1.LogEntry, bool, error) {
	entries, more, err := s.st.GetLog(ctx, id, kind, log, int64Of(p.GetFromSeq()), pageSize(p.GetPageSize(), 64))
	return logEntries(entries), more, err
}

func (s *server) headPage(ctx context.Context, id store.Identity, vault store.ID, p page) ([]*symbolonv1.Head, bool, error) {
	heads, more, err := s.st.GetHeads(ctx, id, vault, int64Of(p.GetFromSeq()), pageSize(p.GetPageSize(), 64))
	out := make([]*symbolonv1.Head, len(heads))
	for i, h := range heads {
		out[i] = &symbolonv1.Head{Seq: uint64Of(h.Seq), PrevHash: h.PrevHash, HeadHash: h.HeadHash, Head: h.Head}
	}
	return out, more, err
}

func (s *server) itemBlobs(ctx context.Context, id store.Identity, vault store.ID, in []*symbolonv1.ItemRef) ([]*symbolonv1.ItemBlob, error) {
	refs := make([]store.ItemRef, len(in))
	for i, r := range in {
		refs[i] = store.ItemRef{Item: id16(r.GetItemId()), Rev: int64Of(r.GetRev()), Hash: r.GetBlobHash()}
	}
	blobs, err := s.st.GetItemBlobs(ctx, id, vault, refs)
	out := make([]*symbolonv1.ItemBlob, len(blobs))
	for i, b := range blobs {
		out[i] = &symbolonv1.ItemBlob{ItemId: b.Item[:], Rev: uint64Of(b.Rev), Blob: b.Blob}
	}
	return out, err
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

func (a accountServer) AppendAccountLogEntry(ctx context.Context, req *symbolonv1.AppendAccountLogEntryRequest) (*symbolonv1.AppendAccountLogEntryResponse, error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	return &symbolonv1.AppendAccountLogEntryResponse{}, a.st.AppendLog(ctx, id, "account", id.Account, logAppend(req.GetEntry()))
}

func (a accountServer) GetAccountLog(ctx context.Context, req *symbolonv1.GetAccountLogRequest) (*symbolonv1.GetAccountLogResponse, error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	entries, more, err := a.logPage(ctx, id, "account", id.Account, req)
	return &symbolonv1.GetAccountLogResponse{Entries: entries, HasMore: more}, err
}

func (a accountServer) PutEnvelope(ctx context.Context, m *symbolonv1.PutEnvelopeRequest) (*symbolonv1.PutEnvelopeResponse, error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	e := store.Envelope{ID: id16(m.GetEnvelopeId()), Recipient: m.GetRecipient(), Payload: m.GetPayload()}
	e.LogSeq = optInt64(m.LogSeq)
	cursor, err := a.st.PutEnvelope(ctx, id, e)
	if err != nil {
		return nil, alreadyExists(err)
	}
	return &symbolonv1.PutEnvelopeResponse{Cursor: uint64Of(cursor)}, nil
}

func (a accountServer) GetEnvelopes(ctx context.Context, m *symbolonv1.GetEnvelopesRequest) (*symbolonv1.GetEnvelopesResponse, error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	out, more, err := a.st.GetEnvelopes(ctx, id, m.GetRecipient(), int64Of(m.GetAfterCursor()), pageSize(m.GetPageSize(), 16))
	if err != nil {
		return nil, err
	}
	return &symbolonv1.GetEnvelopesResponse{Envelopes: envelopes(out), HasMore: more}, nil
}

func (a accountServer) FetchRecoveryMaterial(ctx context.Context, m *symbolonv1.FetchRecoveryMaterialRequest) (*symbolonv1.FetchRecoveryMaterialResponse, error) {
	r, err := a.st.Recovery(ctx, m.GetHandle(), int64Of(m.GetFromSeq()), pageSize(m.GetPageSize(), 256))
	if err != nil {
		return nil, err
	}
	return &symbolonv1.FetchRecoveryMaterialResponse{
		AccountId: r.Account[:], Entries: logEntries(r.Entries), HasMore: r.More, Envelopes: envelopes(r.Envelopes)}, nil
}

func (a accountServer) PutGossip(ctx context.Context, req *symbolonv1.PutGossipRequest) (*symbolonv1.PutGossipResponse, error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	return &symbolonv1.PutGossipResponse{}, a.st.PutGossip(ctx, id, store.Gossip{Authority: id16(req.GetAuthorityId()), Record: req.GetRecord()})
}

func (a accountServer) GetGossip(ctx context.Context, m *symbolonv1.GetGossipRequest) (*symbolonv1.GetGossipResponse, error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	out, more, err := a.st.GetGossip(ctx, id, id16(m.GetAfterAuthorityId()), pageSize(m.GetPageSize(), 16))
	if err != nil {
		return nil, err
	}
	res := &symbolonv1.GetGossipResponse{HasMore: more}
	for _, g := range out {
		res.Records = append(res.Records, &symbolonv1.Gossip{AuthorityId: g.Authority[:], Record: g.Record})
	}
	return res, nil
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

func (v vaultServer) CreateVault(ctx context.Context, req *symbolonv1.CreateVaultRequest) (*symbolonv1.CreateVaultResponse, error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	return &symbolonv1.CreateVaultResponse{}, alreadyExists(v.st.CreateVault(ctx, id, id16(req.GetVaultId())))
}

func (v vaultServer) AppendVaultLogEntry(ctx context.Context, req *symbolonv1.AppendVaultLogEntryRequest) (*symbolonv1.AppendVaultLogEntryResponse, error) {
	vault := id16(req.GetVaultId())
	id, err := v.vaultAccess(ctx, vault)
	if err == nil {
		e := logAppend(req.GetEntry())
		e.Bound = headBound(req.GetHead())
		err = v.st.AppendLog(ctx, id, "vault", vault, e)
	}
	return &symbolonv1.AppendVaultLogEntryResponse{}, err
}

func (v vaultServer) GetVaultLog(ctx context.Context, m *symbolonv1.GetVaultLogRequest) (*symbolonv1.GetVaultLogResponse, error) {
	vault := id16(m.GetVaultId())
	id, err := v.vaultAccess(ctx, vault)
	if err != nil {
		return nil, err
	}
	entries, more, err := v.logPage(ctx, id, "vault", vault, m)
	return &symbolonv1.GetVaultLogResponse{Entries: entries, HasMore: more}, err
}

func (v vaultServer) PutHead(ctx context.Context, m *symbolonv1.PutHeadRequest) (*symbolonv1.PutHeadResponse, error) {
	vault := id16(m.GetVaultId())
	id, err := v.vaultAccess(ctx, vault)
	if err == nil {
		err = v.st.PutHead(ctx, id, vault, store.Head{Seq: int64Of(m.GetSeq()), PrevHash: optHash(m.GetPrevHash()),
			HeadHash: m.GetHeadHash(), Head: m.GetHead(), LogSeq: int64Of(m.GetLogSeq())})
	}
	return &symbolonv1.PutHeadResponse{}, err
}

func (v vaultServer) GetHeads(ctx context.Context, m *symbolonv1.GetHeadsRequest) (*symbolonv1.GetHeadsResponse, error) {
	vault := id16(m.GetVaultId())
	id, err := v.vaultAccess(ctx, vault)
	if err != nil {
		return nil, err
	}
	heads, more, err := v.headPage(ctx, id, vault, m)
	return &symbolonv1.GetHeadsResponse{Heads: heads, HasMore: more}, err
}

func (v vaultServer) PutItemBlobs(ctx context.Context, m *symbolonv1.PutItemBlobsRequest) (*symbolonv1.PutItemBlobsResponse, error) {
	vault := id16(m.GetVaultId())
	id, err := v.vaultAccess(ctx, vault)
	if err == nil {
		blobs := make([]store.ItemBlob, len(m.GetBlobs()))
		for i, b := range m.GetBlobs() {
			blobs[i] = store.ItemBlob{ItemRef: store.ItemRef{Item: id16(b.GetItemId()), Rev: int64Of(b.GetRev())}, Blob: b.GetBlob()}
		}
		err = v.st.PutItemBlobs(ctx, id, vault, v.items, blobs...)
	}
	return &symbolonv1.PutItemBlobsResponse{}, err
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

func (v vaultServer) GetItemBlobs(ctx context.Context, m *symbolonv1.GetItemBlobsRequest) (*symbolonv1.GetItemBlobsResponse, error) {
	vault := id16(m.GetVaultId())
	id, err := v.vaultAccess(ctx, vault)
	if err != nil {
		return nil, err
	}
	blobs, err := v.itemBlobs(ctx, id, vault, m.GetRefs())
	return &symbolonv1.GetItemBlobsResponse{Blobs: blobs}, err
}

type pairingServer struct{ *server }

// OpenPairingWindow opens the pairing window of the caller's account (PR-11).
func (p pairingServer) OpenPairingWindow(ctx context.Context, _ *symbolonv1.OpenPairingWindowRequest) (*symbolonv1.OpenPairingWindowResponse, error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	expires, err := p.st.OpenPairingWindow(ctx, id)
	if err != nil {
		return nil, err
	}
	return &symbolonv1.OpenPairingWindowResponse{ExpiresAt: ts(expires)}, nil
}

func (p pairingServer) CreatePairing(ctx context.Context, m *symbolonv1.CreatePairingRequest) (*symbolonv1.CreatePairingResponse, error) {
	poll := random(auth.TokenSize)
	expires, err := p.st.CreatePairing(ctx, id16(m.GetPairingId()), id16(m.GetAccountId()), m.GetRequest(), auth.PollHash(poll))
	if err != nil {
		return nil, alreadyExists(err)
	}
	return &symbolonv1.CreatePairingResponse{PollToken: poll, ExpiresAt: ts(expires)}, nil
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

func (p pairingServer) GetPairingRequest(ctx context.Context, req *symbolonv1.GetPairingRequestRequest) (*symbolonv1.GetPairingRequestResponse, error) {
	r, err := p.request(ctx, store.Pairing, req.GetPairingId())
	if err != nil {
		return nil, err
	}
	return &symbolonv1.GetPairingRequestResponse{Request: r}, nil
}

func (p pairingServer) CompletePairing(ctx context.Context, req *symbolonv1.CompletePairingRequest) (*symbolonv1.CompletePairingResponse, error) {
	return &symbolonv1.CompletePairingResponse{}, p.complete(ctx, store.Pairing, req.GetPairingId(), req.GetResponse())
}

func (p pairingServer) TakePairingResponse(ctx context.Context, req *symbolonv1.TakePairingResponseRequest) (*symbolonv1.TakePairingResponseResponse, error) {
	ready, response, err := p.st.TakeRendezvousResponse(ctx, nil, store.Pairing, id16(req.GetPairingId()), auth.PollHash(req.GetPollToken()))
	if err != nil {
		return nil, err
	}
	return &symbolonv1.TakePairingResponseResponse{Ready: ready, Response: response}, nil
}

func (p pairingServer) CreateConfirmation(ctx context.Context, req *symbolonv1.CreateConfirmationRequest) (*symbolonv1.CreateConfirmationResponse, error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	poll := random(auth.TokenSize)
	expires, err := p.st.CreateConfirmation(ctx, id, id16(req.GetConfirmationId()), req.GetRequest(), auth.PollHash(poll))
	if err != nil {
		return nil, alreadyExists(err)
	}
	return &symbolonv1.CreateConfirmationResponse{PollToken: poll, ExpiresAt: ts(expires)}, nil
}

func (p pairingServer) GetConfirmationRequest(ctx context.Context, req *symbolonv1.GetConfirmationRequestRequest) (*symbolonv1.GetConfirmationRequestResponse, error) {
	r, err := p.request(ctx, store.Confirmation, req.GetConfirmationId())
	if err != nil {
		return nil, err
	}
	return &symbolonv1.GetConfirmationRequestResponse{Request: r}, nil
}

func (p pairingServer) CompleteConfirmation(ctx context.Context, req *symbolonv1.CompleteConfirmationRequest) (*symbolonv1.CompleteConfirmationResponse, error) {
	return &symbolonv1.CompleteConfirmationResponse{}, p.complete(ctx, store.Confirmation, req.GetConfirmationId(), req.GetResponse())
}

func (p pairingServer) TakeConfirmationResponse(ctx context.Context, req *symbolonv1.TakeConfirmationResponseRequest) (*symbolonv1.TakeConfirmationResponseResponse, error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	ready, response, err := p.st.TakeRendezvousResponse(ctx, &id, store.Confirmation, id16(req.GetConfirmationId()), auth.PollHash(req.GetPollToken()))
	if err != nil {
		return nil, err
	}
	return &symbolonv1.TakeConfirmationResponseResponse{Ready: ready, Response: response}, nil
}
