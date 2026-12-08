package sync

import (
	"context"
	"errors"
	"slices"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

// Fork handling of org and vault logs (03 FR-6…FR-10, 05 §5.1, OI-16, OI-65). A sync never switches a log to
// another branch: a served log that does not hold the mark stops the log (FR-6). The user switches it on a device
// by accepting a resolution (AcceptLogResolution, FR-8), an admin whose device stopped on the abandoned branch
// resolves (ResolveLogFork, FR-7), and after an accepted account switch a sync drops the device's own entries of the
// abandoned account branch (FR-9).

// ErrNoCopy reports a fork that cannot be compared: the client holds no copy of the log, or the fork lies before the
// copy's first entry (07 CS-16). The log stays stopped (03 FR-6).
const ErrNoCopy Error = "sync: no copy of the log reaches the fork"

// LogFork is what a client shows its user before a resolution of an org- or vault-log fork is accepted or made
// (FR-6, FR-8, 05 §5.1): the log, the first differing seq, both entries there (Served is nil if the served log ends
// before it), every entry of the own branch from there on (the server's branch lacks them all), the heads of both
// branches, the accounts whose rights the own branch reduced, those that hold rights only on the own branch, the
// own branch's restrictions that are not roles, and what a resolver carries over (FR-7).
type LogFork struct {
	Log        logs.LogID
	Seq        uint64
	Own        *logs.Entry
	Served     *logs.Entry
	Abandoned  []*logs.Entry // the own branch's entries from Seq on (Abandoned[0] is Own)
	OwnHead    LogRef
	ServedHead LogRef
	Reduced    []ID
	OnlyOwn    []ID
	Ended      []ID                  // break-glass setups the own branch ended (vault logs, 15 BG-2)
	Threshold  uint64                // the threshold the own branch raised to (org logs; 0: none)
	Policy     []string              // policy keys the own branch tightened (org logs)
	Groups     []logs.GroupReduction // members and managers the own branch removed from groups (org logs)
	// Underquorum are the served branch's quorum entries signed by fewer owners or admins than the threshold the own
	// branch raised to (org logs).
	Underquorum []*logs.Entry
	Carry       logs.CarryOver
}

// LogDrop records entries of an abandoned account branch (the own, or a pinned account's after FR-12) that a sync
// dropped from a log copy (FR-9): the log, the first dropped seq and the number of entries.
type LogDrop struct {
	Log     logs.LogID
	From    uint64
	Entries int
}

// branchLog is a replayed served branch of an org or vault log (logs.VaultLog, logs.OrgLog).
type branchLog interface {
	chainCopy
	Entries() []*logs.Entry
	Fork(copied []*logs.Entry) (*logs.LogFork, bool, error)
	Resolve(fk *logs.LogFork) (logs.Resolution, error)
	CanResolve(fk *logs.LogFork, account ID) error
	Carry(fk *logs.LogFork) logs.CarryOver
}

// replayServed fetches an org or vault log from genesis and validates it (LV, VL or OL; an org log only against its
// pin, PN-4). A head that waits for an anchor (AN-1) does not stop it.
func (e *Engine) replayServed(ctx context.Context, w *ClientState, id logs.LogID) (branchLog, error) {
	served, err := e.fetchLog(ctx, id, 0)
	if err != nil {
		return nil, err
	}
	if id.Kind == logs.KindOrg {
		return e.replayOrg(w, id.ID, served)
	}
	v, err := logs.ReplayVault(id.ID, resolver{e}, served)
	return v, anchorPendingOnly(v, served, err)
}

func (e *Engine) replayOrg(w *ClientState, org ID, served []*logs.Entry) (branchLog, error) {
	pin, _ := lookup(w.Orgs, org[:], orgKey) // a copy exists only for a pinned org (syncOrg)
	if err := orgGenesis(served, pin.Org.Genesis); err != nil {
		return nil, err
	}
	o, err := logs.ReplayOrg(org, resolver{e}, served)
	return o, anchorPendingOnly(o, served, err)
}

// branch replays the served log and compares it with the copy (FR-6): ErrNoCopy without a copy or for a fork before
// it, ErrInvalid if the served log holds the whole copy.
func (e *Engine) branch(ctx context.Context, w *ClientState, id logs.LogID) (branchLog, *logs.LogFork, LogFork, error) {
	copied := copyOf(w, id)
	if copied == nil {
		return nil, nil, LogFork{}, ErrNoCopy
	}
	b, err := e.replayServed(ctx, w, id)
	if err != nil {
		return nil, nil, LogFork{}, err
	}
	fk, forked, err := b.Fork(copied)
	if err != nil {
		return nil, nil, LogFork{}, errors.Join(ErrNoCopy, err)
	}
	if !forked {
		return nil, nil, LogFork{}, ErrInvalid
	}
	last, _ := b.Entry(b.Len() - 1) // a replayed log that differs from a copy holds its genesis
	view := LogFork{Log: id, Seq: fk.Seq, Own: fk.Own[0], Served: fk.Served, Abandoned: fk.Own,
		OwnHead: copied[len(copied)-1].Ref(), ServedHead: last.Ref(), Reduced: fk.Reduced, OnlyOwn: fk.OnlyOwn,
		Ended: fk.Ended, Threshold: fk.Threshold, Policy: fk.Policy, Groups: fk.Groups, Underquorum: fk.Underquorum,
		Carry: b.Carry(fk)}
	return b, fk, view, nil
}

// LogForkOf shows a fork of an org or vault log without changing anything: ErrInvalid if the served log holds the
// copy, ErrNoCopy if the fork cannot be compared.
func (e *Engine) LogForkOf(ctx context.Context, id logs.LogID) (LogFork, error) {
	var out LogFork
	err := e.run(ctx, func(w *ClientState) error {
		_, _, view, err := e.branch(ctx, w, id)
		out = view
		return err
	})
	return out, err
}

// AcceptLogResolution lets the user of this device move an org or vault log to the branch the server serves when
// that branch resolves the fork (03 FR-8, 05 §5.1 step 4). It fetches the log from genesis, validates it, compares
// it with the copy (ErrNoCopy, ErrInvalid as in LogForkOf), asks confirm with what FR-8 shows (ErrDeclined on no)
// and switches only if the resolution holds against the copy (logs.ErrFork otherwise, the state unchanged). The
// switch moves the mark and the copy to the served head, records it (Switch with the log) and drops the vault's
// head state and keys (FR-10): the caller loads the keys again and syncs the vault.
func (e *Engine) AcceptLogResolution(ctx context.Context, id logs.LogID, confirm func(LogFork) bool) error {
	return e.run(ctx, func(w *ClientState) error {
		b, fk, view, err := e.branch(ctx, w, id)
		if err != nil {
			return err
		}
		if !confirm(view) {
			return ErrDeclined
		}
		res, err := b.Resolve(fk)
		if err != nil {
			return classify(err)
		}
		e.switchLog(w, id, b, res)
		return nil
	})
}

// switchLog moves a log to an accepted branch (FR-8): mark, copy, switch record, in-memory copy; for a vault the
// head state and keys are dropped (FR-10).
func (e *Engine) switchLog(w *ClientState, id logs.LogID, b branchLog, res logs.Resolution) {
	last, _ := b.Entry(b.Len() - 1)
	setMark(w, id, last.Ref())
	setCopy(w, id, b.Entries())
	w.Switches = append(w.Switches, Switch{Abandoned: res.Abandoned, Resolve: res.Resolve, At: e.now(), Log: &id})
	if o, ok := b.(*logs.OrgLog); ok {
		e.orgs[id.ID] = o
		return
	}
	e.resetVault(w, id.ID)
	e.vault(id.ID).log = b.(*logs.VaultLog) // the next sync of the vault hands it to the write authority
}

// resetVault drops the head state, the in-memory copy and the keys of a vault (FR-10): the head chain is accepted
// again like on a client that never saw the vault. The replica is reset in place, so that callers that hold it see
// the reset.
func (e *Engine) resetVault(w *ClientState, vault ID) {
	*e.vault(vault) = *e.newVault(vault, items.NewVaultState(items.ID(vault)))
	w.Heads = slices.DeleteFunc(w.Heads, func(h HeadState) bool { return h.Vault == vault })
	delete(e.keys.keys, vault)
}

// ResolveLogFork resolves a fork of an org or vault log on the device of an admin whose client stopped on the
// abandoned branch (03 FR-7, 05 §5.1 steps 2–3): it keeps the branch the server serves, shows the fork and the
// carry-over (confirm, ErrDeclined on no), appends a resolve-fork that abandons the copy's entry at the fork point,
// the carry-over (vault: revoke or set-role, end-breakglass; org: remove-member or set-role, set-group,
// set-threshold and set-policy, in the quorum format where OL-6 needs it) and, in a vault log, a rotate with
// envelopes for the kept branch's principals; then it accepts its own
// resolution (FR-8). Everything is checked against the copy before anything is uploaded; whether the own account
// holds the rights on both branches is checked before the user is asked (logs.ErrFork, LogFork.CanResolve). An org whose threshold is above 1 gets a relay proposal for
// the resolve-fork instead (13 QR-3; the outcome names it); the carry-over then follows as separate changes and the
// device accepts the resolution once it is complete. Only a confirmed device resolves (UC-2, logs.ErrUnconfirmed).
func (e *Engine) ResolveLogFork(ctx context.Context, d *account.Device, id logs.LogID, confirm func(LogFork) bool) (QuorumOutcome, error) {
	var out QuorumOutcome
	err := e.run(ctx, func(w *ClientState) error {
		identity, err := quorumIdentity(d) // a confirmed device only (UC-2, 13 QR-5)
		if err != nil {
			return err
		}
		if err := writableDevice(d); err != nil {
			return err
		}
		b, fk, view, err := e.branch(ctx, w, id)
		if err != nil {
			return err
		}
		// The account's authority before the user is asked: a resolution it may not sign is refused anyway.
		if err := b.CanResolve(fk, e.cfg.Account.Log().Account()); err != nil {
			return err
		}
		if !confirm(view) {
			return ErrDeclined
		}
		if o, ok := b.(*logs.OrgLog); ok {
			out, err = e.resolveOrg(ctx, w, o, fk, identity)
			return err
		}
		out = QuorumOutcome{Appended: true, Approvals: 1, Threshold: 1}
		return e.resolveVault(ctx, w, d, b.(*logs.VaultLog), fk, identity)
	})
	return out, err
}

// staged appends new entries to a scratch copy of a log; the first failure is kept and stops later appends.
type staged struct {
	scratch interface{ Append(*logs.Entry) error }
	entries []*logs.Entry
	err     error
}

func (s *staged) add(en *logs.Entry) *logs.Entry {
	s.entries = append(s.entries, en)
	if s.err == nil {
		s.err = s.scratch.Append(en)
	}
	return en
}

// resolveVault appends a vault-log resolution to the served branch v (FR-7): resolve-fork, the carry-over (a revoke
// when the abandoned branch left the principal no role, else a set-role, the server-side membership follows; an
// end-breakglass for every setup the abandoned branch ended) and a rotate.
func (e *Engine) resolveVault(ctx context.Context, w *ClientState, d *account.Device, v *logs.VaultLog,
	fk *logs.LogFork, identity *crypto.AuthorityKeys) error {
	vault := v.Vault()
	scratch, _ := logs.ReplayVault(vault, resolver{e}, v.Entries()) // validated before
	orgRef := e.replayedOrgRef(scratch)
	s := &staged{scratch: scratch}
	s.add(e.nextEntry(scratch, logs.TypeResolveFork, logs.ResolveForkBody{Abandoned: fk.Own[0].Ref()}, orgRef, identity))
	var fs []Followup
	carry := v.Carry(fk)
	for _, c := range carry.Roles {
		typ, body := carryVault(c)
		en := s.add(e.nextEntry(scratch, typ, body, orgRef, identity))
		fs = append(fs, Followup{Log: vaultLog(vault), Entry: en.Ref(), Kind: FollowVaultMember, Target: c.Account,
			Role: c.Role})
	}
	for _, r := range carry.Ended {
		s.add(e.nextEntry(scratch, logs.TypeEndBreakGlass, logs.EndBreakGlassBody{Responder: r}, orgRef, identity))
	}
	tk, epoch := newTK(), scratch.LastEpoch()+1
	refs, envs, err := e.rotateEnvelopes(scratch, identity, vault, epoch, tk)
	if err != nil {
		return err
	}
	rot := s.add(e.nextEntry(scratch, logs.TypeRotate, logs.VaultRotateBody{Epoch: epoch,
		TKCommit: logs.TKCommit(vault, epoch, tk), Envelopes: refs}, orgRef, identity))
	if s.err != nil {
		return s.err
	}
	for i := range envs {
		envs[i].Entry = rot.Ref()
	}
	res, err := scratch.Resolve(fk)
	if err != nil {
		return classify(err)
	}
	// writableDevice and quorumIdentity checked the device; the TK matches the rotate just appended.
	wrap := must(d.KeyringWrap(scratch, epoch, tk))
	if err := e.putKeyring(ctx, wrap); err != nil {
		return err
	}
	if err := e.publish(ctx, s.entries, append(envs, fs...)); err != nil {
		return err
	}
	e.switchLog(w, vaultLog(vault), scratch, res)
	e.keys.put(vault, epoch, tk)
	return nil
}

// carryVault returns the vault-log entry that carries one reduction over (FR-7).
func carryVault(c logs.Carried) (string, any) {
	if c.Role == "" {
		return logs.TypeRevoke, logs.RevokeBody{Principal: c.Account}
	}
	return logs.TypeSetRole, logs.VaultSetRoleBody{Principal: c.Account, Role: logs.Role(c.Role)}
}

// resolveOrg appends an org-log resolution to the served branch o (FR-7), or proposes its resolve-fork when the
// kept branch's threshold or the abandoned branch's (FR-8 (ii)) is above 1; the outcome then names the higher one.
func (e *Engine) resolveOrg(ctx context.Context, w *ClientState, o *logs.OrgLog, fk *logs.LogFork,
	identity *crypto.AuthorityKeys) (QuorumOutcome, error) {
	body := logs.ResolveForkBody{Abandoned: fk.Own[0].Ref()}
	if need := max(o.Threshold(), fk.Quorum()); need > 1 {
		out, err := e.propose(ctx, o, orgChange{typ: logs.TypeResolveFork, body: body, quorum: true}, identity)
		out.Threshold = need
		return out, err
	}
	org := o.ID().ID
	scratch, _ := logs.ReplayOrg(org, resolver{e}, o.Entries()) // validated before
	changes := []orgChange{{typ: logs.TypeResolveFork, body: body, quorum: true}}
	changes = append(changes, carryOrg(o, o.Carry(fk))...)
	s := &staged{scratch: scratch}
	var fs []Followup
	for _, c := range changes {
		en := s.add(e.orgEntry(scratch, c, identity))
		for _, a := range c.accounts {
			fs = append(fs, Followup{Log: orgLog(org), Entry: en.Ref(), Kind: FollowOrgMember, Target: a,
				Role: mirrorRole(scratch, a)})
		}
	}
	if s.err != nil {
		return QuorumOutcome{}, s.err
	}
	res, err := scratch.Resolve(fk)
	if err != nil {
		return QuorumOutcome{}, classify(err)
	}
	if err := e.publish(ctx, s.entries, fs); err != nil {
		return QuorumOutcome{}, err
	}
	e.switchLog(w, orgLog(org), scratch, res)
	return QuorumOutcome{Appended: true, Approvals: 1, Threshold: 1}, nil
}

// carryOrg returns the org changes that carry the abandoned branch's restrictions over at threshold 1 (FR-7): the
// roles (carryRole), then a set-group per group and a set-policy (quorum format).
func carryOrg(o *logs.OrgLog, carry logs.CarryOver) []orgChange {
	var out []orgChange
	for _, c := range carry.Roles {
		out = append(out, carryRole(o, c))
	}
	for _, g := range carry.Groups {
		out = append(out, groupChange(o, g))
	}
	if carry.Policy != nil {
		out = append(out, orgChange{typ: logs.TypeSetPolicy, body: *carry.Policy, quorum: true})
	}
	return out // a raised threshold is never carried here: it makes the resolution a relay proposal (resolveOrg)
}

// carryRole returns the org change that carries one role reduction over (FR-7): remove-member when the abandoned
// branch left the account no role (in the quorum format if it is an owner or admin on the kept branch, OL-6), else
// set-role (always quorum).
func carryRole(o *logs.OrgLog, c logs.Carried) orgChange {
	if c.Role == "" {
		r, _ := o.RoleAt(c.Account, o.Head()) // the head is usable
		return orgChange{typ: logs.TypeRemoveMember, body: logs.RemoveMemberBody{Member: c.Account},
			quorum: adminRole(r), accounts: []ID{c.Account}}
	}
	return orgChange{typ: logs.TypeSetRole, body: logs.OrgSetRoleBody{Member: c.Account, Role: logs.OrgRole(c.Role)},
		quorum: true, accounts: []ID{c.Account}}
}

// writableDevice refuses a device whose account log forked (FR-4) or that has not adopted the current AK (05 §6
// step 7) before a resolution is built.
func writableDevice(d *account.Device) error {
	if d.Forked() {
		return logs.ErrFork
	}
	if !d.AKCurrent() {
		return account.ErrAKOutdated
	}
	return nil
}

// publish stages the follow-ups of new entries (SH-9), appends the entries and performs the follow-ups.
func (e *Engine) publish(ctx context.Context, entries []*logs.Entry, fs []Followup) error {
	if err := e.stage(fs); err != nil {
		return err
	}
	if err := e.appendAll(ctx, entries); err != nil {
		return err
	}
	return e.complete(ctx, fs)
}

// ---- FR-9: entries of an abandoned account branch ----

// switchedLogs returns the account logs whose switch the user accepted on this holder, by account: the own account
// log after FR-5, and the current log of every pinned account whose pin the user moved (FR-12; one whose log cannot
// be fetched now is left out, its entries then stay).
func (e *Engine) switchedLogs(w *ClientState) map[ID]*logs.AccountLog {
	out := map[ID]*logs.AccountLog{}
	for _, s := range w.Switches {
		if s.Log == nil {
			out[e.ownAccount()] = e.cfg.Account.Log()
			continue
		}
		if s.Log.Kind != logs.KindAccount {
			continue
		}
		if l, err := e.peer(s.Log.ID); err == nil {
			out[s.Log.ID] = l
		}
	}
	return out
}

// stopped reports whether err stops a log under FR-6 (a fork or a rollback against the mark).
func stopped(err error) bool {
	if errors.Is(err, ErrFork) {
		return true
	}
	return errors.Is(err, ErrRollback)
}

// dropOwn applies FR-9 to a log whose served copy does not hold the mark: after an accepted switch of the own account
// log (FR-5) or of a pinned account's (FR-12), the suffix of the copy that the served log does not hold is dropped
// when every entry of it is an entry of such an account at a position of its abandoned branch that reduces nobody's
// rights (logs.DroppableAbandoned). The mark goes back to the entry before the suffix, the copy is cut there, the
// in-memory copy is dropped (a vault's head state and keys too, FR-10) and the drop is reported (Dropped). It
// returns whether it dropped.
func (e *Engine) dropOwn(ctx context.Context, w *ClientState, id logs.LogID) (bool, error) {
	switched := e.switchedLogs(w)
	if len(switched) == 0 {
		return false, nil
	}
	copied := copyOf(w, id) // without a copy (nil) there is no divergence below
	served, err := e.fetchLog(ctx, id, 0)
	if err != nil {
		return false, err
	}
	v, forked, err := logs.Divergence(copied, served)
	if err != nil {
		return false, nil // a fork before the copy stays a hard stop
	}
	if !forked {
		return false, nil
	}
	cut := v - copied[0].Seq
	suffix := copied[cut:]
	if !logs.DroppableAbandoned(suffix, func(a ID) (*logs.AccountLog, bool) { l, ok := switched[a]; return l, ok }) {
		return false, nil
	}
	setMark(w, id, served[v-1].Ref())
	setCopy(w, id, copied[:cut]) // an empty copy is removed (fitCopies)
	if id.Kind == logs.KindOrg {
		delete(e.orgs, id.ID)
	} else {
		e.resetVault(w, id.ID)
	}
	e.call.drops = append(e.call.drops, LogDrop{Log: id, From: v, Entries: len(suffix)})
	return true, nil
}

// Dropped returns the entries of abandoned account branches that syncs of this engine dropped (FR-9), in order.
func (e *Engine) Dropped() []LogDrop { return slices.Clone(e.dropped) }

// dropAbandonedHeads drops, at a switch of an account log whose abandoned entry is at seq g (the own, FR-5, or a
// pinned account's, FR-12), the head state of every vault whose accepted chain has an author position of that
// account at seq ≥ g (FR-10): those heads were written on the abandoned branch and no longer validate.
func (e *Engine) dropAbandonedHeads(w *ClientState, account ID, g uint64) {
	for _, h := range slices.Clone(w.Heads) {
		for _, a := range h.Authors {
			if ID(a.Account) != account {
				continue
			}
			if a.Seq >= g {
				e.resetVault(w, h.Vault)
			}
		}
	}
}
