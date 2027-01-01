package sync

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

// MaxHeadRecord bounds an encoded head record before it is decoded (the server's head size limit).
const MaxHeadRecord = 64 << 10

// HeadRecord is how a signed head is stored and served (04 SY-5): the encoded SignedHead and the triples that are
// new or changed relative to its predecessor, so that a reader knows which blobs to fetch. The change list is not
// signed; a wrong list fails the flat hash or the blob checks (HD-5, HD-7).
type HeadRecord struct {
	Head    []byte         `cbor:"head"`
	Changes []items.Triple `cbor:"changes"`
}

// Encode returns the canonical encoding of the record.
func (r *HeadRecord) Encode() []byte { return must(cbor.Marshal(r)) }

// DecodeHeadRecord decodes a head record strictly (size limit, canonical CBOR, no unknown keys). The head inside
// is decoded by core/items when the chain is accepted. Failures are ErrMalformed.
func DecodeHeadRecord(b []byte) (*HeadRecord, error) {
	if len(b) > MaxHeadRecord {
		return nil, ErrMalformed
	}
	var r HeadRecord
	if err := cbor.Unmarshal(b, &r); err != nil {
		return nil, ErrMalformed
	}
	return &r, nil
}

// step returns the record as a step of a head chain.
func (r *HeadRecord) step() items.Step { return items.Step{Head: r.Head, Changes: r.Changes} }

// SyncVault syncs one vault in the order of SY-4: the vault log (FR-2, FR-6, AN-1), then the heads after the last
// accepted head (HD-2…HD-6), then the blobs of new triples and of every accepted triple not held (HD-7). It returns
// the revisions of the accepted chain.
func (e *Engine) SyncVault(ctx context.Context, vault ID) ([]*items.Revision, error) {
	var revs []*items.Revision
	err := e.run(ctx, func(w *ClientState) error {
		r, err := e.syncVault(ctx, w, vault)
		revs = r
		return err
	})
	return revs, err
}

// SyncVaultLog syncs only the log of a vault (FR-2, FR-6, AN-1). After a restart a client syncs the vault log,
// loads the vault's keys (LoadKeyring, AddTK, Keyring.AddEnvelope, which check tk_commit against the log) and then
// syncs the heads with SyncVault.
func (e *Engine) SyncVaultLog(ctx context.Context, vault ID) error {
	return e.run(ctx, func(w *ClientState) error { return e.syncVaultLog(ctx, w, vault, e.vault(vault)) })
}

func (e *Engine) syncVault(ctx context.Context, w *ClientState, id ID) ([]*items.Revision, error) {
	v := e.vault(id)
	if err := e.currentVault(ctx, w, id, v); err != nil {
		return nil, err
	}
	return e.syncHeads(ctx, w, id, v)
}

// currentVault syncs a vault log and checks that this client may use the vault under it.
func (e *Engine) currentVault(ctx context.Context, w *ClientState, id ID, v *vaultReplica) error {
	if err := e.syncVaultLog(ctx, w, id, v); err != nil {
		return err
	}
	if _, err := e.vaultPolicy(v.log); err != nil {
		return err // 13 PO-4…PO-6: the org's policy excludes this client or device
	}
	return e.grantAllows(id, v.log) // 15 TG-5: the own temporary grant has expired
}

// syncVaultLog advances the vault log against its high-water mark (advanceVaultLog). A log that the served log
// stops (FR-6) is advanced once more after a sync dropped the own entries of an abandoned account branch (FR-9).
func (e *Engine) syncVaultLog(ctx context.Context, w *ClientState, id ID, v *vaultReplica) error {
	err := e.advanceVaultLog(ctx, w, id, v)
	if !stopped(err) {
		return err
	}
	dropped, derr := e.dropOwn(ctx, w, vaultLog(id))
	if derr != nil {
		return derr
	}
	if !dropped {
		return err
	}
	return e.advanceVaultLog(ctx, w, id, e.vault(id))
}

// advanceVaultLog advances the vault log against its high-water mark. A copy that does not hold the mark's position
// (after a restart) is rebuilt as a candidate, so that a rejected response leaves the copy unchanged.
func (e *Engine) advanceVaultLog(ctx context.Context, w *ClientState, id ID, v *vaultReplica) error {
	hwm, _ := lookup(w.Logs.Vaults, id[:], hwmKey)
	served, err := e.fetchLog(ctx, vaultLog(id), from(v.log.Len()))
	if err != nil {
		return refusal{err: err, log: vaultLog(id)}
	}
	if err := e.consent(w, v.log, served); err != nil {
		return err
	}
	cand := v.log
	if short(v.log.Len(), hwm.HWM) {
		// A replay, not a Clone: it resolves the signers and evaluates their obligations again (AN-1). A signer's log that
		// cannot be fetched ends it early. That error is reported: the served entries do not follow the shorter copy, which
		// would read as a broken chain (logs.ErrChain).
		have := v.log.Entries()
		cand, err = logs.ReplayVault(id, resolver{e}, have)
		if err := anchorPendingOnly(cand, have, err); err != nil {
			return err
		}
	}
	if err := e.recheck(ctx, w, func() error { return cand.Sync(served) }); err != nil {
		return err
	}
	if err := contains(cand, hwm.HWM); err != nil {
		return err
	}
	v.log = cand
	e.auth.AddVault(cand)
	if cand.Len() == 0 {
		return nil
	}
	last, _ := cand.Entry(cand.Len() - 1)
	w.Logs.Vaults = upsert(w.Logs.Vaults, LogHWM{ID: id, HWM: last.Ref()}, hwmKey)
	setCopy(w, vaultLog(id), cand.Entries()) // together with the mark (07 CS-16)
	return nil
}

// refusal marks an error of fetching an org or vault log itself (not of the logs its replay resolves), so that a
// handover or gossip comparison can tell a log the server no longer serves to the account from a failed validation.
type refusal struct {
	err error
	log logs.LogID
}

func (r refusal) Error() string { return r.err.Error() }

func (r refusal) Unwrap() error { return r.err }

// refused reports whether err is the server's refusal to serve the org or vault log id to the account (ErrForbidden or
// ErrNotFound when fetching the log itself): the account is no longer a member (05 §9) or never was.
func refused(err error, id logs.LogID) bool {
	var r refusal
	if !errors.As(err, &r) {
		return false
	}
	if r.log != id {
		return false // a log that id's replay resolved
	}
	if errors.Is(r.err, ErrForbidden) {
		return true
	}
	return errors.Is(r.err, ErrNotFound)
}

func headKey(h HeadState) []byte { return h.Vault[:] }

// acceptHeads fetches the head records from the last accepted head on and accepts the chain after it.
func (e *Engine) acceptHeads(ctx context.Context, w *ClientState, id ID, v *vaultReplica) ([]*items.Revision, error) {
	recs, steps, blobs, err := e.servedChain(ctx, id, v)
	if err != nil {
		return nil, err
	}
	// The accepted state stays readable when the chain after it is rejected, for example while a head waits for an
	// anchor (AN-1 holds back only the state after that head): after a restart the device holds no blobs until here.
	v.blobs = acceptedBlobs(v.state.Triples(), blobs)
	// The chain is accepted on a copy: a rejected part (a head that waits for an anchor, AN-1) leaves the accepted state,
	// its blobs and its snapshot as they were.
	var st items.VaultState
	var revs []*items.Revision
	err = e.recheck(ctx, w, func() (err error) { // the heads were fetched after the logs they name (SY-8)
		st, revs, err = e.acceptServed(w, id, v, recs, steps, blobs)
		return err
	})
	if err != nil {
		return nil, err
	}
	if err := e.keepHead(w, id, &st); err != nil {
		return nil, err
	}
	settleWritten(w, id, &st)
	*v.state = st
	v.blobs = acceptedBlobs(v.state.Triples(), blobs)
	v.accepted = recs
	return revs, nil
}

// personalVault returns the id of the own personal vault.
func (e *Engine) personalVault() ID {
	pv, _ := e.cfg.Account.Log().PersonalVault()
	return pv
}

// keepHead records the accepted state of a vault with a head that the state does not hold yet; also one accepted by an
// earlier operation that failed later on and so did not persist it (CS-10). A vault other than the personal one whose
// items leave no room in the client state is ErrStateTooLarge and keeps its former record, so that it fails alone
// (CS-22).
func (e *Engine) keepHead(w *ClientState, id ID, st *items.VaultState) error {
	snap, ok := st.Snapshot()
	if !ok {
		return nil
	}
	if cur, _ := lookup(w.Heads, id[:], headKey); cur.Hash == Hash(snap.Head.Hash()) {
		return nil
	}
	before := w.Heads
	w.Heads = upsert(slices.Clone(before), headState(snap), headKey)
	if id == e.personalVault() {
		return nil // save decides
	}
	if err := room(w); err != nil {
		w.Heads = before
		return err
	}
	return nil
}

// servedChain fetches the head records after the last accepted head of a vault, as steps, with the blobs of the
// accepted triples and of the records' changes; the accepted triples must be unchanged (HD-5a).
func (e *Engine) servedChain(ctx context.Context, id ID, v *vaultReplica) (
	[]*HeadRecord, []items.Step, items.BlobMap, error) {
	cur, has := v.state.Head()
	start := uint64(0)
	if has {
		start = cur.Seq
	}
	page, err := e.cfg.Transport.GetHeads(ctx, id, start)
	if err != nil {
		return nil, nil, nil, err
	}
	recs, err := decodeRecords(page.Records)
	if err != nil {
		return nil, nil, nil, err
	}
	if has {
		recs, err = dropAccepted(recs, cur)
		if err != nil {
			return nil, nil, nil, err
		}
	}
	blobs, err := e.fetchBlobs(ctx, id, v, recs)
	if err != nil {
		return nil, nil, nil, err
	}
	steps := make([]items.Step, 0, len(recs))
	for _, r := range recs {
		steps = append(steps, r.step())
	}
	if err := v.state.CheckUnchanged(blobs, steps); err != nil {
		return nil, nil, nil, classify(err)
	}
	return recs, steps, blobs, nil
}

// acceptedBlobs returns the blobs of the accepted triples that blobs holds (fetchBlobs keys every blob by its own
// hash). A triple that the served chain changes and whose blob the server withholds has none (CheckUnchanged leaves
// it to the chain, HD-5a).
func acceptedBlobs(triples []items.Triple, blobs items.BlobMap) items.BlobMap {
	out := items.BlobMap{}
	for _, t := range triples {
		if b, ok := blobs[t.Blob]; ok {
			out[t.Blob] = b
		}
	}
	return out
}

// headMark returns the head mark of a vault in the newest switch of the own account log, with that switch (07
// CS-13a): only a switch of the device's own resolution carries head marks.
func headMark(w *ClientState, vault ID) (HeadRef, Switch, bool) {
	for i := len(w.Switches) - 1; i >= 0; i-- {
		sw := w.Switches[i]
		if sw.Log != nil {
			continue
		}
		h, ok := lookup(sw.Heads, vault[:], headRefKey)
		return h, sw, ok
	}
	return HeadRef{}, Switch{}, false
}

// preRotationHeads returns how many leading records end at the vault's head mark (0 without a mark or when the
// records do not hold it: a zero hash is no head's) and the reader for them: against the own account log before the
// resolution of that switch.
func (e *Engine) preRotationHeads(w *ClientState, vault ID, recs []*HeadRecord, v *logs.VaultLog) (int, *items.Reader) {
	mark, sw, _ := headMark(w, vault)
	for i, r := range recs {
		sh, err := items.DecodeSignedHead(r.Head)
		if err != nil {
			break // judged by core/items with the rest of the chain
		}
		if Hash(sh.HeadHash) == mark.Hash { // the head hash covers the seq
			l := e.cfg.Account.Log()
			pre, _ := logs.ReplayAccount(l.Account(), l.Entries()[:min(sw.Resolve.Seq, l.Len())]) // a validated prefix
			return i + 1, e.preReader(pre, v)
		}
	}
	return 0, e.Reader()
}

// preReader reads heads against the own account log pre (instead of the device's) and the vault log v.
func (e *Engine) preReader(pre *logs.AccountLog, v *logs.VaultLog) *items.Reader {
	a := NewAuthority(keptResolver{e: e, own: pre})
	a.AddVault(v)
	return &items.Reader{Authority: a, Keys: e.keys}
}

func decodeRecords(raw [][]byte) ([]*HeadRecord, error) {
	out := make([]*HeadRecord, 0, len(raw))
	for _, b := range raw {
		r, err := DecodeHeadRecord(b)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// dropAccepted removes the client's last accepted head from the front of the served records. A server that serves
// nothing from that position ends below the client's head (rollback). A different first record stays and is
// classified by core/items (rollback, fork or missing).
func dropAccepted(recs []*HeadRecord, cur items.HeadRef) ([]*HeadRecord, error) {
	if len(recs) == 0 {
		return nil, errNoHead
	}
	sh, err := items.DecodeSignedHead(recs[0].Head)
	if err != nil {
		return recs, nil
	}
	if sh.HeadHash != cur.Hash {
		return recs, nil
	}
	return recs[1:], nil
}

// blobRef names the blob of a triple (04 SY-6: by content, so that race losers at the same revision number are
// never fetched).
func blobRef(t items.Triple) BlobRef {
	return BlobRef{Item: ID(t.Item), Rev: t.Rev, Hash: Hash(t.Blob)}
}

// fetchBlobs returns the blobs of the accepted triples (held or fetched) and of the records' changes, by blob hash.
func (e *Engine) fetchBlobs(ctx context.Context, id ID, v *vaultReplica, recs []*HeadRecord) (items.BlobMap, error) {
	out := items.BlobMap{}
	var refs []BlobRef
	for _, t := range v.state.Triples() {
		b, ok := v.blobs[t.Blob]
		if ok {
			out[t.Blob] = b
			continue
		}
		refs = append(refs, blobRef(t))
	}
	for _, r := range recs {
		for _, t := range r.Changes {
			refs = append(refs, blobRef(t))
		}
	}
	if len(refs) == 0 {
		return out, nil
	}
	got, err := e.cfg.Transport.GetBlobs(ctx, id, refs)
	if err != nil {
		return nil, err
	}
	for _, b := range got {
		out[items.Hash(crypto.Hash(b.Bytes))] = b.Bytes
	}
	return out, nil
}

// Position returns the usable head of a vault log and the epoch in force there: the values a writer seals new
// revisions with (IT-4, IT-6).
func (e *Engine) Position(vault ID) (items.LogRef, uint64) {
	l := e.vault(vault).log
	return toItemsRef(l.Head()), l.Epoch()
}

// NextHead builds the head that commits changes on top of the accepted head at the vault log's usable head
// (items.VaultState.NextHead).
func (e *Engine) NextHead(vault ID, identity *crypto.AuthorityKeys, changes []*items.Sealed) (*items.Step, error) {
	p, _ := e.Position(vault)
	return e.vault(vault).state.NextHead(identity, p, e.Author(), changes)
}

// WriteHead uploads the sealed revisions and the head record of step (SY-3: a lost race for the head position is
// ErrConflict; sync, rebase and write rev + 1 again) and then syncs the vault, which accepts the own head like any
// other, also when a rotation by another own device crossed it (written.go); a chain that does not hold the own head
// then is ErrNotStored (SY-9), and a sync that fails is a SentError. A head that its readers would reject is not
// uploaded, as an entry the log rules reject (AppendVault): one at a position where the own account holds no write (HD-3:
// logs.ErrUnauthorised), or one signed with an identity that a rotation by another own device replaced
// (items.ErrIntegrity). An unconfirmed or forked device writes no head (07 UC-2, 03 FR-4: logs.ErrUnconfirmed, logs.ErrFork), nor does one without the account key of the
// current epoch (05 §6 step 7: account.ErrAKOutdated). An admin's device writes no new revisions while a rotation of the
// vault is pending (ErrRotationPending, 05 RV-7): it completes the rotation first; an empty head (HD-8) is written. The
// blobs of a lost race stay at the server unreferenced and block nothing (04 SY-6, 05 RB-9).
func (e *Engine) WriteHead(ctx context.Context, vault ID, step *items.Step, sealed []*items.Sealed) ([]*items.Revision,
	error) {
	if err := e.mayWrite(); err != nil {
		return nil, err
	}
	if len(sealed) > 0 {
		if _, own := e.OwesRotation(vault); own {
			return nil, ErrRotationPending
		}
	}
	sh, err := items.DecodeSignedHead(step.Head)
	if err != nil {
		return nil, ErrInvalid
	}
	if err := sh.Verify(e.auth); err != nil {
		return nil, err
	}
	if err := e.buildable(vault); err != nil {
		return nil, err
	}
	t := e.cfg.Transport
	blobs := make([]BlobData, 0, len(sealed))
	changes := make([]items.Triple, 0, len(sealed))
	refs := make([]BlobRef, 0, len(sealed))
	for _, s := range sealed {
		blobs = append(blobs, BlobData{Item: ID(s.Header.Item), Rev: s.Header.Rev, Bytes: s.Bytes})
		changes = append(changes, s.Triple())
		refs = append(refs, blobRef(s.Triple()))
	}
	rec := HeadRecord{Head: step.Head, Changes: changes}
	h := HeadAppend{Seq: sh.Head.Seq, LogSeq: sh.Head.VaultLog.Seq, Prev: (*Hash)(sh.Head.Prev), Hash: Hash(sh.HeadHash),
		Record: rec.Encode()}
	if err := e.noteWritten(HeadRef{Vault: vault, Seq: h.Seq, Hash: h.Hash}); err != nil {
		return nil, err
	}
	end, err := e.together(ctx, func(ctx context.Context) {
		_ = e.cfg.Transport.PutBlobs(ctx, vault, blobs...)
		_ = e.cfg.Transport.PutHead(ctx, vault, h)
		e.readLog(ctx, vaultLog(vault))
		e.readHeads(ctx, vault)
		_, _ = e.cfg.Transport.GetBlobs(ctx, vault, refs)
	})
	if err != nil {
		return nil, err
	}
	defer end()
	if err := t.PutBlobs(ctx, vault, blobs...); err != nil {
		return nil, err
	}
	if err := t.PutHead(ctx, vault, h); err != nil {
		return nil, err
	}
	revs, err := e.SyncVault(ctx, vault)
	if errors.Is(err, ErrConflict) {
		return nil, &SentError{Err: errUnread}
	}
	if err != nil {
		return nil, &SentError{Err: err}
	}
	if err := e.vault(vault).headStored(step.Head); err != nil {
		return nil, err
	}
	return revs, nil
}

// AppendAccount uploads account-log entries that the device already validated and committed, in order, and syncs
// the account log, which must hold them then (SY-9).
func (e *Engine) AppendAccount(ctx context.Context, entries []*logs.Entry) ([]Notice, error) {
	if err := e.appendAll(ctx, entries); err != nil {
		return nil, err
	}
	n, err := e.SyncAccount(ctx)
	if err != nil {
		return nil, err
	}
	return n, e.accountStored(entries)
}

// AppendVault uploads the entries of one vault log in order (a genesis registers the vault first) and syncs the
// vault log (not its heads). Before anything is uploaded the entries are validated on a scratch copy of the served
// log (LV, VL-1…VL-7, SR-2…SR-5), which must hold the high-water mark: an entry that the vault-log rules reject is
// never uploaded, so no caller can make the log unusable for every member (FR-6). A log that waits for an anchor
// (AN-1) is validated up to it; the entries may be that anchor. An unconfirmed or forked device appends nothing
// (07 UC-2, 03 FR-4). An entry that names a head must name the end of the chain that the server serves (HD-12).
func (e *Engine) AppendVault(ctx context.Context, vault ID, entries []*logs.Entry) error {
	if err := e.mayWrite(); err != nil {
		return err
	}
	for _, en := range entries {
		if en.Log != vaultLog(vault) {
			return ErrInvalid
		}
	}
	if err := e.run(ctx, func(w *ClientState) error { return e.checkVault(ctx, w, vault, entries) }); err != nil {
		return err
	}
	return e.send(ctx, nil, nil, entries, nil, func() error {
		return e.synced(ctx, vault, entries, e.SyncVaultLog(ctx, vault))
	})
}

// checkVault validates entries on top of a scratch copy of the served vault log (see AppendVault). A batch that
// starts with a genesis is validated on an empty copy. Entries for a position that the served log holds lost the race
// for it, and entries whose signer's account another own device rotated meanwhile were signed with the identity before:
// both are ErrConflict (prepare them again).
func (e *Engine) checkVault(ctx context.Context, w *ClientState, vault ID, entries []*logs.Entry) error {
	if len(entries) == 0 {
		return nil
	}
	var served []*logs.Entry
	if entries[0].Seq > 0 {
		var err error
		if served, err = e.fetchLog(ctx, vaultLog(vault), 0); err != nil {
			return err
		}
	}
	epoch := e.cfg.Account.Log().Epoch().Epoch
	var scratch *logs.VaultLog
	if err := e.recheck(ctx, w, func() (err error) { // the served entries may name positions beyond the copies (SY-8)
		scratch, err = logs.ReplayVault(vault, resolver{e}, served)
		return anchorPendingOnly(scratch, served, err)
	}); err != nil {
		return err
	}
	if e.cfg.Account.Log().Epoch().Epoch != epoch {
		return fmt.Errorf("%w: another device of the account rotated it", ErrConflict)
	}
	hwm, _ := lookup(w.Logs.Vaults, vault[:], hwmKey)
	if err := contains(scratch, hwm.HWM); err != nil {
		return err
	}
	if entries[0].Seq < scratch.Len() {
		return fmt.Errorf("%w: another entry holds position %d of the vault log", ErrConflict, entries[0].Seq)
	}
	end, err := e.endFor(ctx, w, scratch, entries)
	if err != nil {
		return err
	}
	for _, en := range entries {
		if err := scratch.Append(en); err != nil {
			return err
		}
		if h := logs.BoundHead(en); !h.IsZero() && h != end.bound {
			return fmt.Errorf("%w: the entry does not name the end of the head chain (HD-12)", ErrConflict)
		}
	}
	return nil
}

// endFor returns the end of the head chain if one of the signed entries that follow l may name a head (HD-12).
func (e *Engine) endFor(ctx context.Context, w *ClientState, l *logs.VaultLog, entries []*logs.Entry) (chainEnd, error) {
	if !slices.ContainsFunc(entries, func(en *logs.Entry) bool { return en.V >= logs.HeadVersion }) {
		return chainEnd{}, nil
	}
	return e.vaultEnd(ctx, w, l)
}

// appendOf returns what the server gets for a validated entry.
func appendOf(en *logs.Entry) Append {
	return Append{Seq: en.Seq, Prev: en.Prev, Hash: en.Hash(), Bytes: en.Encode(), Head: logs.BoundHead(en)}
}

// appendAll uploads entries in order; the genesis of a vault registers the vault first.
func (e *Engine) appendAll(ctx context.Context, entries []*logs.Entry) error {
	for _, en := range entries {
		if en.Seq == 0 && en.Log.Kind == logs.KindVault {
			if err := e.cfg.Transport.CreateVault(ctx, en.Log.ID); err != nil {
				return err
			}
		}
		if err := e.cfg.Transport.AppendLog(ctx, en.Log, appendOf(en)); err != nil {
			return err
		}
	}
	return nil
}

// WrapRecipient returns the recipient tag under which a wrap of the given kind is stored ("wrap/identity",
// "wrap/ak-prev", "wrap/keyring").
func WrapRecipient(kind string) []byte { return []byte("wrap/" + kind) }

// Publish stores everything an account operation produced (account.Output): the wraps under WrapRecipient first (05 §6
// step 3: once a rotate is in the log, the other devices need them; a wrap whose entries never arrive is orphaned and
// harmless, RB-3), the account-log entries (then the account log is synced), the AK envelopes under the recipient's kid
// with the position of the entry they name, and the personal-vault entries (then the personal vault log is synced).
// ErrNotStored means that the account log does not hold the change; a part that the server did not keep although the log
// holds the change is ErrMissing (SY-9).
// All but the personal-vault entries goes in one request if the transport can (SY-12).
func (e *Engine) Publish(ctx context.Context, out *account.Output) error {
	end, err := e.together(ctx, func(ctx context.Context) {
		_ = e.putWraps(ctx, out.Blobs)
		_ = e.appendAll(ctx, out.Account)
		_ = e.putEnvelopes(ctx, out.Envelopes)
		e.readLog(ctx, accountLog(e.ownAccount()))
	})
	if err != nil {
		return err
	}
	defer end()
	if err := e.putWraps(ctx, out.Blobs); err != nil {
		if len(out.Account) == 0 {
			return incomplete(err) // the entries were stored before (journal, fork resolution)
		}
		return err
	}
	if err := e.appendAll(ctx, out.Account); err != nil {
		return err
	}
	if _, err := e.SyncAccount(ctx); err != nil {
		return err
	}
	if err := e.accountStored(out.Account); err != nil {
		return err
	}
	return incomplete(e.publishRest(ctx, out))
}

// publishRest stores what follows the account-log entries of an operation (Publish).
func (e *Engine) publishRest(ctx context.Context, out *account.Output) error {
	if err := e.putEnvelopes(ctx, out.Envelopes); err != nil {
		return err
	}
	if len(out.Vault) == 0 {
		return nil
	}
	return e.AppendVault(ctx, out.Vault[0].Log.ID, out.Vault)
}

func (e *Engine) putEnvelopes(ctx context.Context, envelopes []account.Envelope) error {
	l := e.cfg.Account.Log()
	for _, env := range envelopes {
		seq, _ := l.Find(env.Entry) // the device committed the entry before
		if err := e.putOwn(ctx, Envelope{ID: logs.NewID(), Recipient: env.Recipient[:], LogSeq: &seq,
			Payload: env.Bytes}); err != nil {
			return err
		}
	}
	return nil
}

func (e *Engine) putWraps(ctx context.Context, blobs []account.Blob) error {
	for _, b := range blobs {
		if err := e.putWrap(ctx, b); err != nil {
			return err
		}
	}
	return nil
}

// LoadKeyring syncs the personal vault log, loads the device's older AKs through the ak-prev chain (AK-4,
// Device.LoadAKChain, OI-31), fetches the keyring wraps of the own account and adds every TK of the personal vault
// that opens under an AK epoch the device holds and passes tk_commit (TK-1, TK-2). It returns the number of keys
// added. A missing or wrong ak-prev wrap stops the walk (the AKs found so far are kept); the epochs it would have
// opened then stay without a key, which a later read reports as ErrNoKey.
func (e *Engine) LoadKeyring(ctx context.Context, d *account.Device) (int, error) {
	pv, _ := d.Log().PersonalVault()
	n := 0
	err := e.run(ctx, func(w *ClientState) error {
		k, err := e.loadKeyring(ctx, w, d, pv)
		n = k
		return err
	})
	return n, err
}

func (e *Engine) loadKeyring(ctx context.Context, w *ClientState, d *account.Device, pv ID) (int, error) {
	v := e.vault(pv)
	if err := e.syncVaultLog(ctx, w, pv, v); err != nil {
		return 0, err
	}
	if err := e.LoadAKChain(ctx, d); err != nil {
		return 0, err
	}
	envs, err := e.cfg.Transport.GetEnvelopes(ctx, WrapRecipient(account.BlobKeyring), 0)
	if err != nil {
		return 0, err
	}
	n := 0
	for ep := uint64(0); ep <= v.log.Epoch(); ep++ {
		n += e.openKeyring(d, v.log, ep, envs)
	}
	return n, nil
}

// LoadAKChain fetches the ak-prev wraps of the own account and walks the chain from the device's current AK back
// to epoch 0 (AK-4, Device.LoadAKChain), so that keyring wraps, names and identity wraps of older epochs open. A
// device at epoch 0 fetches nothing. A missing or wrong wrap ends the walk without an error (the AKs found so far
// are kept); only a transport failure is returned.
func (e *Engine) LoadAKChain(ctx context.Context, d *account.Device) error {
	if d.AKEpoch() == 0 {
		return nil
	}
	envs, err := e.cfg.Transport.GetEnvelopes(ctx, WrapRecipient(account.BlobAKPrev), 0)
	if err != nil {
		return err
	}
	wraps := make([][]byte, 0, len(envs))
	for _, env := range envs {
		wraps = append(wraps, env.Payload)
	}
	_, _ = d.LoadAKChain(wraps)
	return nil
}

// openKeyring adds the TK of one epoch from the first wrap that opens; it returns 1 if one did.
func (e *Engine) openKeyring(d *account.Device, v *logs.VaultLog, epoch uint64, envs []Envelope) int {
	for _, env := range envs {
		tk, err := d.OpenKeyring(v, epoch, env.Payload)
		if err != nil {
			continue
		}
		e.keys.put(v.Vault(), epoch, tk)
		return 1
	}
	return 0
}

// OpenAK fetches the AK envelopes addressed to the authority keys and opens the one of the newest entry that
// delivers an AK to it (AK-3, LatestAKDelivery). The genesis authority before any rotation has none (ErrNotFound).
func (e *Engine) OpenAK(ctx context.Context, keys *crypto.AuthorityKeys) (crypto.Secret, error) {
	l := e.cfg.Account.Log()
	d, ok := l.LatestAKDelivery(keys.Kid())
	if !ok {
		return nil, ErrNotFound
	}
	kid := keys.Kid()
	envs, err := e.cfg.Transport.GetEnvelopes(ctx, kid[:], 0)
	if err != nil {
		return nil, err
	}
	var last error = ErrNotFound
	for _, env := range envs {
		ak, _, err := l.OpenAK(keys, d.Entry.Hash, nil, env.Payload)
		if err == nil {
			return ak, nil
		}
		last = err
	}
	return nil, last
}

// LoadIdentity fetches the identity wraps of the own account and loads the identity of the current epoch into the
// device (ID-K1, account.Device.LoadIdentity). If no wrap opens it returns the last failure (account.ErrIdentity).
func (e *Engine) LoadIdentity(ctx context.Context, d *account.Device) error {
	envs, err := e.cfg.Transport.GetEnvelopes(ctx, WrapRecipient(account.BlobIdentity), 0)
	if err != nil {
		return err
	}
	var last error = account.ErrIdentity
	for _, env := range envs {
		err := d.LoadIdentity(env.Payload)
		if err == nil {
			return nil
		}
		last = err
	}
	return last
}
