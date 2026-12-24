package sync

import (
	"context"
	"errors"
	"slices"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

// Resolution is an account-log fork resolution prepared for the user of this device (05 §5 steps 1–2, OI-66). The
// branch to keep is always the one the server serves: the server appends only to its own head, so a resolution of
// another branch could not be uploaded.
type Resolution struct {
	Fork // the first differing seq, both entries there with their signers (Own: the abandoned branch's entry)
	// Keep is the served branch from genesis, validated.
	Keep []*logs.Entry
	// Abandoned is the abandoned branch from genesis when it is not this device's copy (a fork another device
	// reported, given by the caller); nil when this device leaves its own branch.
	Abandoned []*logs.Entry
	// Remove are the authorities active at Keep's head, other than this device, that signed entries of the
	// abandoned branch from the fork point on (05 §5 step 4: pre-selected, the user confirms).
	Remove []ID
	// Envelopes are the AK envelopes of Keep's active recovery authorities (05 §4 steps 4–6 on the kept branch).
	Envelopes account.Envelopes
	// Personal is the served personal vault log, validated against Keep (the rotation of the resolution follows
	// it, AL-6; a device on the abandoned branch holds a copy validated against that branch).
	Personal *logs.VaultLog
	// Switch is true when this device stood on the abandoned branch: publishing the resolution moves it to Keep.
	Switch bool
	// Kept are the positions of Keep's org and vault logs and heads that become this device's pre-rotation
	// positions when it switches (03 AN-2, 07 CS-13a, OI-271); nil unless Switch. They are recorded in the client
	// state as well, so that RecoverResolution finds them after a crash.
	Kept *Kept
}

// Params returns the parameters of account.Device.ResolveFork for the recovery code and the authorities the user
// confirmed to remove (from Remove).
func (r Resolution) Params(code string, remove []ID) account.ResolveParams {
	return account.ResolveParams{Keep: r.Keep, Abandon: r.Own.Ref(), Code: code, Envelopes: r.Envelopes,
		Remove: remove, Abandoned: r.Abandoned, Personal: r.Personal}
}

// PrepareResolution prepares a fork resolution with a recovery code (05 §5, OI-66). It fetches the account log from
// genesis and validates it (its replay error otherwise). The abandoned branch is this device's acknowledged copy
// when the served log diverges from it (the persisted mark must be held by the copy, as in AcceptResolution); when
// the served log continues the copy, the device is on the served branch and resolves a fork another device
// reported: abandoned must be that device's branch from genesis (it is validated; the server never serves it). A
// served log that diverges neither from the copy nor from abandoned is ErrInvalid. It fetches the envelopes of the
// kept branch's recovery authorities and pre-selects the authorities to remove. A device that switches also
// validates the org and vault logs of its state against the kept branch and takes the last heads of their vaults
// (Kept, OI-271): before the resolution's rotation exists, so that they are pre-rotation positions (AN-2). It
// records them in the client state (07 CS-13a; a device on the served branch clears them) and changes nothing else
// (the write counter grows, CS-4).
func (e *Engine) PrepareResolution(ctx context.Context, d *account.Device, abandoned []*logs.Entry) (Resolution,
	error) {
	var r Resolution
	err := e.run(ctx, func(w *ClientState) error {
		served, err := e.fetchLog(ctx, accountLog(d.Log().Account()), 0)
		if err != nil {
			return err
		}
		keep, err := logs.ReplayAccount(d.Log().Account(), served)
		if err != nil {
			return classify(err)
		}
		own, _ := logs.ReplayAccount(d.Log().Account(), d.Log().Entries()[:acknowledged(d)]) // validated before
		if err := contains(own, w.Logs.Account); err != nil {
			return err
		}
		left := own
		f, forked := own.ForkPoint(served)
		r.Switch = forked
		if !forked {
			if left, err = logs.ReplayAccount(d.Log().Account(), abandoned); err != nil {
				return classify(err)
			}
			if f, forked = left.ForkPoint(served); !forked {
				return ErrInvalid
			}
			r.Abandoned = abandoned
		}
		mine, _ := left.Entry(f)
		r.Fork = Fork{Seq: f, Own: mine, Served: served[f], OwnSigners: signers(left, mine),
			ServedSigners: signers(left, served[f])}
		r.Keep = served
		r.Remove = preselect(left, keep, f, d.Authority())
		if r.Personal, err = e.personalOf(ctx, keep); err != nil {
			return err
		}
		if r.Envelopes, err = e.recoveryEnvelopes(ctx, keep); err != nil {
			return err
		}
		w.Kept = nil
		if r.Switch {
			if r.Kept, err = e.keptPositions(ctx, w, keep, mine.Ref()); err != nil {
				return err
			}
			w.Kept = r.Kept
		}
		return nil
	})
	return r, err
}

// preselect returns the authorities active at keep's head, other than own, that signed an entry of the abandoned
// branch from seq f on (without duplicates, in the order of the entries). A kid active on keep is that authority on
// both branches (AL-2: kids are unique); identity signatures name no authority.
func preselect(left, keep *logs.AccountLog, f uint64, own ID) []ID {
	var out []ID
	for _, en := range left.Entries()[f:] {
		for _, s := range en.Sigs {
			a, ok := keep.ActiveByKid(s.Kid)
			if !ok || a.ID == own || slices.Contains(out, a.ID) {
				continue
			}
			out = append(out, a.ID)
		}
	}
	return out
}

// personalOf fetches the personal vault log from genesis and validates it against the account log l alone (the
// personal vault has no other member, VL-1).
func (e *Engine) personalOf(ctx context.Context, l *logs.AccountLog) (*logs.VaultLog, error) {
	pv, _ := l.PersonalVault()
	served, err := e.fetchLog(ctx, vaultLog(pv), 0)
	if err != nil {
		return nil, err
	}
	dir := logs.NewDirectory()
	_ = dir.AddAccount(l) // a validated log into an empty directory
	v, err := logs.ReplayVault(pv, dir, served)
	return v, classify(err)
}

// recoveryEnvelopes fetches the AK envelopes of every active recovery authority of the kept branch, keyed by the
// entry their position names (AK-3; ResolveFork opens only the one that matches the newest delivery and ak_commit).
func (e *Engine) recoveryEnvelopes(ctx context.Context, keep *logs.AccountLog) (account.Envelopes, error) {
	envs := account.Envelopes{}
	for _, a := range keep.Authorities() {
		if a.Kind != logs.AuthorityRecovery || a.Removed {
			continue
		}
		kid := a.Kid()
		got, err := e.cfg.Transport.GetEnvelopes(ctx, kid[:], 0)
		if err != nil {
			return nil, err
		}
		for _, env := range got {
			if env.LogSeq == nil {
				continue
			}
			if en, ok := keep.Entry(*env.LogSeq); ok {
				envs[account.EnvelopeKey{Entry: en.Hash(), Recipient: kid}] = env.Payload
			}
		}
	}
	return envs, nil
}

// PublishResolution publishes a fork resolution this device wrote with account.Device.ResolveFork from r (05 §5 step
// 4): the wraps, then the account-log entries; when the device left its own branch (r.Switch) the switch is recorded in the
// same state write that moves the mark to the new branch (switchOwn). Then the envelopes and the personal-vault rotate
// are stored (Publish). An upload of the account entries that fails leaves the state as it
// was; a process that stops after it and before the state write is recovered by RecoverResolution.
func (e *Engine) PublishResolution(ctx context.Context, r Resolution, out *account.Output) error {
	if err := e.putWraps(ctx, out.Blobs); err != nil {
		return err
	}
	err := e.run(ctx, func(w *ClientState) error {
		if err := e.appendAll(ctx, out.Account); err != nil {
			return err
		}
		settle := func() error { _, err := e.syncAccount(ctx, w); return err }
		if r.Switch {
			i := slices.IndexFunc(out.Account, isResolveFork)
			settle = func() error { return e.switchOwn(ctx, w, r.Own.Ref(), out.Account[i].Ref()) }
		}
		if err := settle(); err != nil {
			return err
		}
		return e.accountStored(out.Account)
	})
	if err != nil {
		return err
	}
	return e.Publish(ctx, &account.Output{Envelopes: out.Envelopes, Vault: out.Vault})
}

func isResolveFork(en *logs.Entry) bool { return en.Type == logs.TypeResolveFork }

// RecoverResolution records the switch of this device's own fork resolution when the process that published it
// stopped after the account entries reached the server and before the state write that records the switch (05 §5,
// RB-4, OI-271). The device was restored from the journal's saved state against the served log; resolution are the
// journalled account entries. They must hold a resolve-fork and lie in the device's log (else ErrInvalid). The
// switch is recorded as PublishResolution does (switchOwn) only when the state still holds the kept positions that
// PrepareResolution recorded for exactly its abandoned entry (07 CS-13a): that proves this device stood on the
// abandoned branch and has not recorded the switch yet (the switch consumes them). Otherwise there is nothing to
// record: the device resolved from the kept branch, or the switch was recorded already.
func (e *Engine) RecoverResolution(ctx context.Context, resolution []*logs.Entry) error {
	return e.run(ctx, func(w *ClientState) error {
		i := slices.IndexFunc(resolution, isResolveFork)
		if i < 0 {
			return ErrInvalid
		}
		l := e.cfg.Account.Log()
		for _, en := range resolution {
			if l.Contains(en.Ref()) != nil {
				return ErrInvalid
			}
		}
		if !Recovers(w, resolution[i]) {
			return nil
		}
		return e.switchOwn(ctx, w, w.Kept.Abandoned, resolution[i].Ref())
	})
}

// Recovers reports whether a state holds the kept positions of the resolve-fork entry rf of this device (07
// CS-13a): the device prepared a resolution that abandons its own branch and has not recorded its switch yet.
func Recovers(st *ClientState, rf *logs.Entry) bool {
	var b logs.ResolveForkBody
	if cbor.Unmarshal(rf.Body, &b) != nil {
		return false
	}
	return st.Kept != nil && st.Kept.Abandoned == b.Abandoned
}

// switchOwn records the switch of this device's own resolution to the kept branch (05 §5) in the state write that
// moves the mark: heads of the own account written at or after the fork point are dropped (FR-10), the switch
// carries the kept branch's head marks, the account log is synced onto the new branch, the kept org and vault
// positions become the marks (keepPositions, OI-271) and own entries of the abandoned branch at the end of the
// personal vault log are dropped (FR-9). Other logs follow at their next sync.
func (e *Engine) switchOwn(ctx context.Context, w *ClientState, abandoned, resolve LogRef) error {
	e.dropAbandonedHeads(w, e.ownAccount(), abandoned.Seq)
	w.Written = nil // signed on the abandoned branch
	sw := Switch{Abandoned: abandoned, Resolve: resolve, At: e.now()}
	if k := w.Kept; k != nil && k.Abandoned == abandoned {
		sw.Heads = k.Heads
	}
	w.Switches = append(w.Switches, sw)
	w.Logs.Account = LogRef{}
	if _, err := e.syncAccount(ctx, w); err != nil {
		return err
	}
	if err := e.keepPositions(ctx, w, abandoned, resolve.Seq); err != nil {
		return err
	}
	// The copy of the personal vault may end with own entries of the abandoned branch (its re-anchoring), which the
	// resolution's personal rotate must replace (FR-9). A drop that fails here is done by the next sync; the upload
	// of the personal rotate then reports the divergence.
	pv, _ := e.cfg.Account.Log().PersonalVault()
	_, _ = e.dropOwn(ctx, w, vaultLog(pv))
	return nil
}

// keptPositions validates, before the resolution exists, the org and vault logs of the client state against the
// kept branch keep and takes the last served head of every such vault (05 §5, OI-271).
func (e *Engine) keptPositions(ctx context.Context, w *ClientState, keep *logs.AccountLog, abandoned LogRef) (*Kept,
	error) {
	kl, err := e.keptLogs(ctx, w, keep, nil)
	if err != nil {
		return nil, err
	}
	k := &Kept{Abandoned: abandoned, Orgs: []LogHWM{}, Vaults: []LogHWM{}, Heads: []HeadRef{}}
	for _, l := range kl {
		hwm := LogHWM{ID: l.id.ID, HWM: l.entries[len(l.entries)-1].Ref()}
		if l.id.Kind == logs.KindOrg {
			k.Orgs = append(k.Orgs, hwm)
			continue
		}
		k.Vaults = append(k.Vaults, hwm)
		h, ok, err := e.lastHead(ctx, l.id.ID)
		if err != nil {
			return nil, err
		}
		if ok {
			k.Heads = append(k.Heads, h)
		}
	}
	return k, nil
}

// lastHead returns the last head the server serves for a vault (none: false). The chain is fetched from its first
// head: the device's accepted head may be one of the abandoned branch (FR-10). A head record that does not decode
// gives no mark (its chain is judged when it is synced).
func (e *Engine) lastHead(ctx context.Context, vault ID) (HeadRef, bool, error) {
	page, err := e.cfg.Transport.GetHeads(ctx, vault, 0)
	if err != nil {
		return HeadRef{}, false, err
	}
	n := len(page.Records)
	if n == 0 {
		return HeadRef{}, false, nil
	}
	r, err := DecodeHeadRecord(page.Records[n-1])
	if err != nil {
		return HeadRef{}, false, nil
	}
	sh, err := items.DecodeSignedHead(r.Head)
	if err != nil {
		return HeadRef{}, false, nil
	}
	return HeadRef{Vault: vault, Seq: sh.Head.Seq, Hash: Hash(sh.HeadHash)}, true, nil
}

// keptLog is a served org or vault log validated against a kept branch, from genesis.
type keptLog struct {
	id      logs.LogID
	entries []*logs.Entry
}

// keptLogs fetches every org and vault log the client state holds a mark for and validates it against the account
// log own (the kept branch before the resolution): the org logs first, so that org-owned vaults validate against
// them (VL-7). With at, a log is validated up to the position at returns for it, and a log without one, or whose
// served log does not hold it, is left out. A log the server no longer serves to the account (05 §9), that does not
// decode or validate, or (an org log) that does not have its pinned genesis (PN-4) is left out as well; other errors
// of the transport stop.
func (e *Engine) keptLogs(ctx context.Context, w *ClientState, own *logs.AccountLog,
	at func(logs.LogID) (LogRef, bool)) ([]keptLog, error) {
	res := keptResolver{e: e, own: own, orgs: map[ID]*logs.OrgLog{}}
	var out []keptLog
	for _, h := range w.Logs.Orgs {
		id := orgLog(h.ID)
		served, err := e.keptServed(ctx, id, at)
		if err != nil {
			return nil, err
		}
		if served == nil {
			continue
		}
		pin, _ := lookup(w.Orgs, h.ID[:], orgKey)
		if orgGenesis(served, pin.Org.Genesis) != nil {
			continue
		}
		o, err := logs.ReplayOrg(h.ID, res, served)
		if anchorPendingOnly(o, served, err) != nil {
			continue
		}
		res.orgs[h.ID] = o
		out = append(out, keptLog{id: id, entries: served})
	}
	for _, h := range w.Logs.Vaults {
		id := vaultLog(h.ID)
		served, err := e.keptServed(ctx, id, at)
		if err != nil {
			return nil, err
		}
		if served == nil {
			continue
		}
		v, err := logs.ReplayVault(h.ID, res, served)
		if anchorPendingOnly(v, served, err) != nil {
			continue
		}
		out = append(out, keptLog{id: id, entries: served})
	}
	return out, nil
}

// keptServed fetches a log from genesis for keptLogs: nil for a log to leave out (refused by the server, empty,
// entries that do not decode, no position from at or a served log that does not hold it), else up to the position.
func (e *Engine) keptServed(ctx context.Context, id logs.LogID, at func(logs.LogID) (LogRef, bool)) ([]*logs.Entry,
	error) {
	raw, err := e.cfg.Transport.GetLog(ctx, id, 0)
	if errors.Is(err, ErrForbidden) {
		return nil, nil
	}
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	served, _ := logs.DecodeEntries(raw) // nil if an entry does not decode
	if len(served) == 0 {
		return nil, nil
	}
	if at == nil {
		return served, nil
	}
	p, ok := at(id)
	if !ok {
		return nil, nil
	}
	if uint64(len(served)) <= p.Seq || served[p.Seq].Hash() != p.Hash {
		return nil, nil
	}
	return served[:p.Seq+1], nil
}

// keepPositions makes the kept positions recorded for the abandoned entry (Kept) this device's pre-rotation
// positions after the switch (05 §5, OI-271): every kept log is fetched again and validated up to its position
// against the account log before the resolution (the first resolve seq entries); after FR-9 dropped own entries of
// the abandoned branch from it, a log whose mark the validated prefix holds gets the position as its mark and the
// prefix as its copy (the in-memory copy, a prefix of it once FR-9 dropped, is extended by the next sync). Other logs
// keep their marks. Kept is removed in any case.
func (e *Engine) keepPositions(ctx context.Context, w *ClientState, abandoned LogRef, resolve uint64) error {
	k := w.Kept
	w.Kept = nil
	if k == nil || k.Abandoned != abandoned {
		return nil
	}
	marks := map[logs.LogID]LogRef{}
	for _, h := range k.Orgs {
		marks[orgLog(h.ID)] = h.HWM
	}
	for _, h := range k.Vaults {
		marks[vaultLog(h.ID)] = h.HWM
	}
	l := e.cfg.Account.Log()
	pre, _ := logs.ReplayAccount(l.Account(), l.Entries()[:min(resolve, l.Len())]) // a prefix of the validated log
	kl, err := e.keptLogs(ctx, w, pre, func(id logs.LogID) (LogRef, bool) {
		r, ok := marks[id]
		return r, ok
	})
	if err != nil {
		return err
	}
	for _, kept := range kl {
		if _, err := e.dropOwn(ctx, w, kept.id); err != nil {
			return err
		}
		if !holds(kept.entries, markOf(w, kept.id)) {
			continue
		}
		setMark(w, kept.id, kept.entries[len(kept.entries)-1].Ref())
		setCopy(w, kept.id, kept.entries)
	}
	return nil
}

// holds reports whether a log from genesis holds a mark (a zero mark: nothing validated yet).
func holds(entries []*logs.Entry, mark LogRef) bool {
	if isZero(mark) {
		return true
	}
	if mark.Seq >= uint64(len(entries)) {
		return false
	}
	return entries[mark.Seq].Hash() == mark.Hash
}

// keptResolver resolves the own account to a branch other than the device's log (the kept branch before a
// resolution, 05 §5) and orgs to logs validated against it; other accounts as the engine does.
type keptResolver struct {
	e    *Engine
	own  *logs.AccountLog
	orgs map[ID]*logs.OrgLog
}

// Account implements logs.Resolver.
func (r keptResolver) Account(id ID) (*logs.AccountLog, error) {
	if id == r.own.Account() {
		return r.own, nil
	}
	return r.e.peer(id)
}

// Org implements logs.Resolver: an org log validated against the same branch, with the genesis named by ref.
func (r keptResolver) Org(ref logs.OrgRef) (*logs.OrgLog, error) {
	o, ok := r.orgs[ref.Org]
	if !ok {
		return nil, ErrNotFound
	}
	if o.Ref().Genesis != ref.Genesis {
		return nil, crypto.ErrKeyChanged
	}
	return o, nil
}
