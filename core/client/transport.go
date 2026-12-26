package client

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"sync/atomic"

	"golang.org/x/sync/errgroup"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Limits of the server (api/symbolon/v1), checked before a request is sent.
const (
	maxEntry       = 1 << 20
	maxHead        = 64 << 10
	maxBlob        = 1<<20 + 64<<10
	maxEnvelope    = 320 << 10
	maxRecipient   = 64
	maxRdvRequest  = 16 << 10
	maxRdvResponse = 384 << 10
	maxGossip      = 128 << 10
	logPage        = 256 // entries and heads per page
	envelopePage   = 64
	gossipPage     = 64
	// A slow line must take each request with revisions within the timeout, also several at a time: small ones.
	getBatch      = 64        // revisions per GetItemBlobs
	getParallel   = 4         // GetItemBlobs at a time
	putBatch      = 256       // revisions per PutItemBlobs
	putBatchBytes = 512 << 10 // bytes of the revisions in one PutItemBlobs, unless one alone is larger
	recoveryPage  = 256
)

// checkSize refuses empty payloads (sync.ErrInvalid) and payloads above limit (sync.ErrTooLarge).
func checkSize(b []byte, limit int) error {
	if len(b) == 0 {
		return sync.ErrInvalid
	}
	if len(b) > limit {
		return sync.ErrTooLarge
	}
	return nil
}

// pager tracks the bytes of a list operation that follows server pages, also of several at a time.
type pager struct {
	total atomic.Int64
	max   int64
}

// add counts n bytes against the limit of the operation.
func (p *pager) add(n int) error {
	if p.total.Add(int64(n)) > p.max {
		return ErrLimit
	}
	return nil
}

func (s *Session) pager() *pager { return &pager{max: int64(s.c.maxTotal)} }

// more checks a page boundary: a page that announces more must advance the cursor (next > cur) and not be empty.
func more(hasMore bool, n int, advanced bool) (bool, error) {
	if !hasMore {
		return false, nil
	}
	if n == 0 {
		return false, ErrProtocol
	}
	if !advanced {
		return false, ErrProtocol
	}
	return true, nil
}

func hashBytes(h *sync.Hash) []byte {
	if h == nil {
		return nil
	}
	return h[:]
}

// GetLog implements sync.Transport, page by page: the own account log, another account's log (co-members and
// authors, SharingService), org logs and vault logs.
func (s *Session) GetLog(ctx context.Context, log logs.LogID, from uint64) ([][]byte, error) {
	switch log.Kind {
	case logs.KindAccount:
		if log.ID != s.Account() {
			return s.collectLog(from, func(seq uint64) ([]*symbolonv1.LogEntry, bool, error) {
				r, err := unary(ctx, s, s.svc.share.GetPeerAccountLog, &symbolonv1.GetPeerAccountLogRequest{
					AccountId: log.ID[:], FromSeq: seq, PageSize: logPage})
				return r.GetEntries(), r.GetHasMore(), err
			})
		}
		return s.collectLog(from, func(seq uint64) ([]*symbolonv1.LogEntry, bool, error) {
			r, err := unary(ctx, s, s.svc.account.GetAccountLog, &symbolonv1.GetAccountLogRequest{FromSeq: seq,
				PageSize: logPage})
			return r.GetEntries(), r.GetHasMore(), err
		})
	case logs.KindVault:
		return s.collectLog(from, func(seq uint64) ([]*symbolonv1.LogEntry, bool, error) {
			r, err := unary(ctx, s, s.svc.vault.GetVaultLog, &symbolonv1.GetVaultLogRequest{VaultId: log.ID[:],
				FromSeq: seq, PageSize: logPage})
			return r.GetEntries(), r.GetHasMore(), err
		})
	case logs.KindOrg:
		return s.collectLog(from, func(seq uint64) ([]*symbolonv1.LogEntry, bool, error) {
			r, err := unary(ctx, s, s.svc.share.GetOrgLog, &symbolonv1.GetOrgLogRequest{OrgId: log.ID[:],
				FromSeq: seq, PageSize: logPage})
			return r.GetEntries(), r.GetHasMore(), err
		})
	default:
		return nil, ErrUnimplemented
	}
}

// collectLog follows the pages of a log from seq from on.
func (s *Session) collectLog(from uint64, page func(uint64) ([]*symbolonv1.LogEntry, bool, error)) ([][]byte, error) {
	p := s.pager()
	var out [][]byte
	for {
		entries, hasMore, err := page(from)
		if err != nil {
			return nil, err
		}
		next := from
		for _, e := range entries {
			if err := p.add(len(e.GetEntry())); err != nil {
				return nil, err
			}
			out = append(out, e.GetEntry())
			next = e.GetSeq() + 1
		}
		again, err := more(hasMore, len(entries), next > from)
		if err != nil {
			return nil, err
		}
		if !again {
			return out, nil
		}
		from = next
	}
}

// AppendLog implements sync.Transport: the own account log, an org log or a vault log. An append that loses the race to an
// identical entry (a repeated request, or the genesis that CreateAccount stored) succeeds. Every add-authority
// entry appended to the account log is registered with the server, so that the new authority can sign in (spec/05
// §1 step 6; PR-5 before the pairing response; §4 step 7). Only a vault-log entry names a head (spec/03 §5.1); it goes
// to the server next to the entry (spec/04 SY-10).
func (s *Session) AppendLog(ctx context.Context, log logs.LogID, e sync.Append) error {
	if err := checkSize(e.Bytes, maxEntry); err != nil {
		return err
	}
	if !e.Head.IsZero() && log.Kind != logs.KindVault {
		return sync.ErrInvalid
	}
	entry := &symbolonv1.LogAppend{Seq: e.Seq, PrevHash: hashBytes(e.Prev), EntryHash: e.Hash[:], Entry: e.Bytes}
	var err error
	switch log.Kind {
	case logs.KindAccount:
		if log.ID != s.Account() {
			return sync.ErrForbidden
		}
		_, err = unary(ctx, s, s.svc.account.AppendAccountLogEntry, &symbolonv1.AppendAccountLogEntryRequest{Entry: entry})
	case logs.KindVault:
		_, err = unary(ctx, s, s.svc.vault.AppendVaultLogEntry, &symbolonv1.AppendVaultLogEntryRequest{
			VaultId: log.ID[:], Entry: entry, Head: headBinding(e.Head)})
	case logs.KindOrg:
		_, err = unary(ctx, s, s.svc.share.AppendOrgLogEntry, &symbolonv1.AppendOrgLogEntryRequest{
			OrgId: log.ID[:], Entry: entry})
	default:
		return ErrUnimplemented
	}
	if errors.Is(err, sync.ErrConflict) {
		err = s.sameEntry(ctx, log, e, err)
	}
	if err != nil {
		return err
	}
	if log.Kind != logs.KindAccount {
		return nil
	}
	return s.register(ctx, e.Bytes)
}

// headBinding is the head that a vault-log entry names for the server (nil: the entry has no field head).
func headBinding(h logs.HeadBinding) *symbolonv1.HeadBinding {
	if h.IsZero() {
		return nil
	}
	ref, named := h.Head()
	if !named {
		return &symbolonv1.HeadBinding{}
	}
	return &symbolonv1.HeadBinding{Seq: &ref.Seq, Hash: ref.Hash[:]}
}

// sameEntry returns nil if the stored entry at e.Seq is e itself, and conflict otherwise.
func (s *Session) sameEntry(ctx context.Context, log logs.LogID, e sync.Append, conflict error) error {
	stored, err := s.GetLog(ctx, log, e.Seq)
	if err != nil {
		return conflict
	}
	if len(stored) == 0 {
		return conflict
	}
	if !bytes.Equal(stored[0], e.Bytes) {
		return conflict
	}
	return nil
}

// register registers the authority an add-authority entry adds.
func (s *Session) register(ctx context.Context, entry []byte) error {
	en, err := logs.Decode(entry)
	if err != nil {
		return sync.ErrInvalid
	}
	if en.Type != logs.TypeAddAuthority {
		return nil
	}
	var b logs.AddAuthorityBody
	if err := cbor.Unmarshal(en.Body, &b); err != nil {
		return sync.ErrInvalid
	}
	return s.RegisterAuthority(ctx, b.Authority.ID, b.Authority.Kind, b.Authority.Bundle.B)
}

// CreateVault implements sync.Transport.
func (s *Session) CreateVault(ctx context.Context, vault sync.ID) error {
	_, err := unary(ctx, s, s.svc.vault.CreateVault, &symbolonv1.CreateVaultRequest{VaultId: vault[:]})
	return err
}

// GetHeads implements sync.Transport: the head records (spec/04 SY-5) from seq from on, page by page.
func (s *Session) GetHeads(ctx context.Context, vault sync.ID, from uint64) (sync.HeadPage, error) {
	return s.collectHeads(from, func(seq uint64) ([]*symbolonv1.Head, bool, error) {
		r, err := unary(ctx, s, s.svc.vault.GetHeads, &symbolonv1.GetHeadsRequest{VaultId: vault[:], FromSeq: seq,
			PageSize: logPage})
		return r.GetHeads(), r.GetHasMore(), err
	})
}

// collectHeads follows the pages of a head chain from seq from on. The numbers that the server states must have no gap.
func (s *Session) collectHeads(from uint64, page func(uint64) ([]*symbolonv1.Head, bool, error)) (sync.HeadPage, error) {
	p := s.pager()
	var out sync.HeadPage
	for {
		heads, hasMore, err := page(from)
		if err != nil {
			return sync.HeadPage{}, err
		}
		next := from
		for _, h := range heads {
			if h.GetSeq() != next {
				return sync.HeadPage{}, ErrProtocol
			}
			if err := p.add(len(h.GetHead())); err != nil {
				return sync.HeadPage{}, err
			}
			out.Records = append(out.Records, h.GetHead())
			stated := logs.HeadRef{Seq: h.GetSeq()}
			copy(stated.Hash[:], h.GetHeadHash()) // one of another length is not the hash of the record either
			out.End = logs.BindHead(stated)
			next++
		}
		again, err := more(hasMore, len(heads), next > from)
		if err != nil {
			return sync.HeadPage{}, err
		}
		if !again {
			return out, nil
		}
		from = next
	}
}

// PutHead implements sync.Transport.
func (s *Session) PutHead(ctx context.Context, vault sync.ID, h sync.HeadAppend) error {
	if err := checkSize(h.Record, maxHead); err != nil {
		return err
	}
	_, err := unary(ctx, s, s.svc.vault.PutHead, &symbolonv1.PutHeadRequest{VaultId: vault[:], Seq: h.Seq,
		PrevHash: hashBytes(h.Prev), HeadHash: h.Hash[:], Head: h.Record, LogSeq: &h.LogSeq})
	return err
}

// GetBlobs implements sync.Transport.
func (s *Session) GetBlobs(ctx context.Context, vault sync.ID, refs []sync.BlobRef) ([]sync.BlobData, error) {
	return s.collectBlobs(ctx, refs, func(ctx context.Context, batch []*symbolonv1.ItemRef) ([]*symbolonv1.ItemBlob, error) {
		res, err := unary(ctx, s, s.svc.vault.GetItemBlobs, &symbolonv1.GetItemBlobsRequest{VaultId: vault[:], Refs: batch})
		return res.GetBlobs(), err
	})
}

// collectBlobs fetches the revisions in requests of at most getBatch, getParallel at a time.
func (s *Session) collectBlobs(ctx context.Context, refs []sync.BlobRef, fetch fetchBlobs) ([]sync.BlobData, error) {
	g, ctx := errgroup.WithContext(ctx)
	g.SetLimit(getParallel)
	batches := slices.Collect(slices.Chunk(refs, getBatch))
	parts := make([][]sync.BlobData, len(batches))
	p := s.pager()
	for i, batch := range batches {
		g.Go(func() (err error) {
			parts[i], err = collectBatch(ctx, p, batch, fetch)
			return err
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}
	return slices.Concat(parts...), nil
}

type fetchBlobs func(context.Context, []*symbolonv1.ItemRef) ([]*symbolonv1.ItemBlob, error)

// collectBatch fetches at most getBatch revisions. A response may end early (the server's limit in bytes): what it lacks
// is asked for again, until a response brings none of the revisions. Those left then are absent.
func collectBatch(ctx context.Context, p *pager, refs []sync.BlobRef, fetch fetchBlobs) ([]sync.BlobData, error) {
	var out []sync.BlobData
	for len(refs) > 0 {
		req := make([]*symbolonv1.ItemRef, 0, len(refs))
		for _, r := range refs {
			req = append(req, &symbolonv1.ItemRef{ItemId: r.Item[:], Rev: r.Rev, BlobHash: r.Hash[:]})
		}
		blobs, err := fetch(ctx, req)
		if err != nil {
			return nil, err
		}
		got := map[sync.BlobRef]bool{}
		for _, b := range blobs {
			item, err := toID(b.GetItemId())
			if err != nil {
				return nil, err
			}
			if err := p.add(len(b.GetBlob())); err != nil {
				return nil, err
			}
			got[sync.BlobRef{Item: item, Rev: b.GetRev(), Hash: crypto.Hash(b.GetBlob())}] = true
			out = append(out, sync.BlobData{Item: item, Rev: b.GetRev(), Bytes: b.GetBlob()})
		}
		missing := slices.DeleteFunc(slices.Clone(refs), func(r sync.BlobRef) bool { return got[r] })
		if len(missing) == len(refs) {
			break
		}
		refs = missing
	}
	return out, nil
}

// PutBlobs implements sync.Transport: as many revisions per request as putBatch and putBatchBytes allow. The server
// stores those of one request together or not at all.
func (s *Session) PutBlobs(ctx context.Context, vault sync.ID, blobs ...sync.BlobData) error {
	for _, b := range blobs {
		if err := checkSize(b.Bytes, maxBlob); err != nil {
			return err
		}
	}
	for len(blobs) > 0 {
		req := &symbolonv1.PutItemBlobsRequest{VaultId: vault[:]}
		size := 0
		for _, b := range blobs[:min(putBatch, len(blobs))] {
			if size += len(b.Bytes); size > putBatchBytes && len(req.Blobs) > 0 {
				break
			}
			req.Blobs = append(req.Blobs, &symbolonv1.ItemBlob{ItemId: b.Item[:], Rev: b.Rev, Blob: b.Bytes})
		}
		if _, err := unary(ctx, s, s.svc.vault.PutItemBlobs, req); err != nil {
			return err
		}
		blobs = blobs[len(req.Blobs):]
	}
	return nil
}

// PutEnvelope implements sync.Transport.
func (s *Session) PutEnvelope(ctx context.Context, e sync.Envelope) (uint64, error) {
	if err := checkSize(e.Recipient, maxRecipient); err != nil {
		return 0, err
	}
	if err := checkSize(e.Payload, maxEnvelope); err != nil {
		return 0, err
	}
	res, err := unary(ctx, s, s.svc.account.PutEnvelope, &symbolonv1.PutEnvelopeRequest{EnvelopeId: e.ID[:],
		Recipient: e.Recipient, LogSeq: e.LogSeq, Payload: e.Payload})
	if err != nil {
		return 0, err
	}
	return res.GetCursor(), nil
}

// envelopes converts envelopes from the server.
func envelopes(p *pager, in []*symbolonv1.Envelope) ([]sync.Envelope, error) {
	out := make([]sync.Envelope, 0, len(in))
	for _, e := range in {
		id, err := toID(e.GetEnvelopeId())
		if err != nil {
			return nil, err
		}
		if err := p.add(len(e.GetPayload())); err != nil {
			return nil, err
		}
		out = append(out, sync.Envelope{ID: id, Recipient: e.GetRecipient(), LogSeq: e.LogSeq, Payload: e.GetPayload(),
			Cursor: e.GetCursor()})
	}
	return out, nil
}

// GetEnvelopes implements sync.Transport, page by page.
func (s *Session) GetEnvelopes(ctx context.Context, recipient []byte, after uint64) ([]sync.Envelope, error) {
	if err := checkSize(recipient, maxRecipient); err != nil {
		return nil, err
	}
	p := s.pager()
	var out []sync.Envelope
	for {
		r, err := unary(ctx, s, s.svc.account.GetEnvelopes, &symbolonv1.GetEnvelopesRequest{Recipient: recipient,
			AfterCursor: after, PageSize: envelopePage})
		if err != nil {
			return nil, err
		}
		page, err := envelopes(p, r.GetEnvelopes())
		if err != nil {
			return nil, err
		}
		out = append(out, page...)
		next := after
		if len(page) > 0 {
			next = page[len(page)-1].Cursor
		}
		again, err := more(r.GetHasMore(), len(page), next > after)
		if err != nil {
			return nil, err
		}
		if !again {
			return out, nil
		}
		after = next
	}
}

// FetchRecovery implements sync.Transport (public). Every page counts against the server's per-account limit of
// 10 fetches per hour; a page holds 256 entries, so an account log of up to 256 entries costs one fetch.
func (s *Session) FetchRecovery(ctx context.Context, handle string) (sync.RecoveryMaterial, error) {
	p := s.pager()
	var m sync.RecoveryMaterial
	from := uint64(0)
	for {
		r, err := unary(ctx, s, s.svc.account.FetchRecoveryMaterial, &symbolonv1.FetchRecoveryMaterialRequest{
			Handle: handle, FromSeq: from, PageSize: recoveryPage})
		if err != nil {
			return sync.RecoveryMaterial{}, err
		}
		account, err := toID(r.GetAccountId())
		if err != nil {
			return sync.RecoveryMaterial{}, err
		}
		if from == 0 {
			m.Account = account
			if m.Envelopes, err = envelopes(p, r.GetEnvelopes()); err != nil {
				return sync.RecoveryMaterial{}, err
			}
		}
		if account != m.Account {
			return sync.RecoveryMaterial{}, ErrProtocol
		}
		next := from
		for _, e := range r.GetEntries() {
			if err := p.add(len(e.GetEntry())); err != nil {
				return sync.RecoveryMaterial{}, err
			}
			m.Entries = append(m.Entries, e.GetEntry())
			next = e.GetSeq() + 1
		}
		again, err := more(r.GetHasMore(), len(r.GetEntries()), next > from)
		if err != nil {
			return sync.RecoveryMaterial{}, err
		}
		if !again {
			return m, nil
		}
		from = next
	}
}

// OpenPairingWindow implements sync.Transport.
func (s *Session) OpenPairingWindow(ctx context.Context) error {
	_, err := unary(ctx, s, s.svc.pairing.OpenPairingWindow, &symbolonv1.OpenPairingWindowRequest{})
	return err
}

// CreatePairing implements sync.Transport (public).
func (s *Session) CreatePairing(ctx context.Context, pid, account sync.ID, request []byte) ([]byte, error) {
	if err := checkSize(request, maxRdvRequest); err != nil {
		return nil, err
	}
	res, err := unary(ctx, s, s.svc.pairing.CreatePairing, &symbolonv1.CreatePairingRequest{PairingId: pid[:],
		AccountId: account[:], Request: request})
	if err != nil {
		return nil, err
	}
	return pollToken(res.GetPollToken())
}

// pollToken checks a poll token from the server.
func pollToken(b []byte) ([]byte, error) {
	if len(b) != tokenSize {
		return nil, ErrProtocol
	}
	return b, nil
}

// GetPairingRequest implements sync.Transport.
func (s *Session) GetPairingRequest(ctx context.Context, pid sync.ID) ([]byte, error) {
	res, err := unary(ctx, s, s.svc.pairing.GetPairingRequest, &symbolonv1.GetPairingRequestRequest{PairingId: pid[:]})
	if err != nil {
		return nil, err
	}
	return res.GetRequest(), nil
}

// CompletePairing implements sync.Transport.
func (s *Session) CompletePairing(ctx context.Context, pid sync.ID, response []byte) error {
	if err := checkSize(response, maxRdvResponse); err != nil {
		return err
	}
	_, err := unary(ctx, s, s.svc.pairing.CompletePairing, &symbolonv1.CompletePairingRequest{PairingId: pid[:],
		Response: response})
	return err
}

// TakePairingResponse implements sync.Transport (public, needs the poll token).
func (s *Session) TakePairingResponse(ctx context.Context, pid sync.ID, poll []byte) (bool, []byte, error) {
	res, err := unary(ctx, s, s.svc.pairing.TakePairingResponse, &symbolonv1.TakePairingResponseRequest{
		PairingId: pid[:], PollToken: poll})
	if err != nil {
		return false, nil, err
	}
	return res.GetReady(), res.GetResponse(), nil
}

// CreateConfirmation implements sync.Transport.
func (s *Session) CreateConfirmation(ctx context.Context, cid sync.ID, request []byte) ([]byte, error) {
	if err := checkSize(request, maxRdvRequest); err != nil {
		return nil, err
	}
	res, err := unary(ctx, s, s.svc.pairing.CreateConfirmation, &symbolonv1.CreateConfirmationRequest{
		ConfirmationId: cid[:], Request: request})
	if err != nil {
		return nil, err
	}
	return pollToken(res.GetPollToken())
}

// GetConfirmationRequest implements sync.Transport.
func (s *Session) GetConfirmationRequest(ctx context.Context, cid sync.ID) ([]byte, error) {
	res, err := unary(ctx, s, s.svc.pairing.GetConfirmationRequest, &symbolonv1.GetConfirmationRequestRequest{
		ConfirmationId: cid[:]})
	if err != nil {
		return nil, err
	}
	return res.GetRequest(), nil
}

// CompleteConfirmation implements sync.Transport.
func (s *Session) CompleteConfirmation(ctx context.Context, cid sync.ID, response []byte) error {
	if err := checkSize(response, maxRdvResponse); err != nil {
		return err
	}
	_, err := unary(ctx, s, s.svc.pairing.CompleteConfirmation, &symbolonv1.CompleteConfirmationRequest{
		ConfirmationId: cid[:], Response: response})
	return err
}

// TakeConfirmationResponse implements sync.Transport.
func (s *Session) TakeConfirmationResponse(ctx context.Context, cid sync.ID, poll []byte) (bool, []byte, error) {
	res, err := unary(ctx, s, s.svc.pairing.TakeConfirmationResponse, &symbolonv1.TakeConfirmationResponseRequest{
		ConfirmationId: cid[:], PollToken: poll})
	if err != nil {
		return false, nil, err
	}
	return res.GetReady(), res.GetResponse(), nil
}

// PutGossip implements sync.Transport: the server keeps the newest record per authority, taken from the record.
func (s *Session) PutGossip(ctx context.Context, record []byte) error {
	if err := checkSize(record, maxGossip); err != nil {
		return err
	}
	g, err := sync.DecodeGossipRecord(record)
	if err != nil {
		return sync.ErrInvalid
	}
	_, err = unary(ctx, s, s.svc.account.PutGossip, &symbolonv1.PutGossipRequest{AuthorityId: g.Authority[:],
		Record: record})
	return err
}

// GetGossip implements sync.Transport, page by page.
func (s *Session) GetGossip(ctx context.Context) ([][]byte, error) {
	p := s.pager()
	var out [][]byte
	var after []byte
	for {
		r, err := unary(ctx, s, s.svc.account.GetGossip, &symbolonv1.GetGossipRequest{AfterAuthorityId: after,
			PageSize: gossipPage})
		if err != nil {
			return nil, err
		}
		next := after
		for _, g := range r.GetRecords() {
			if err := p.add(len(g.GetRecord())); err != nil {
				return nil, err
			}
			out = append(out, g.GetRecord())
			next = g.GetAuthorityId()
		}
		again, err := more(r.GetHasMore(), len(r.GetRecords()), bytes.Compare(next, after) > 0)
		if err != nil {
			return nil, err
		}
		if !again {
			return out, nil
		}
		if _, err := toID(next); err != nil {
			return nil, err
		}
		after = next
	}
}
