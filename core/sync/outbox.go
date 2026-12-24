package sync

import (
	"bytes"
	"context"
	"errors"
	"slices"

	"github.com/WayneNani/symbolon/core/logs"
)

// Follow-ups (05 §8.1 SH-9, 07 §2 outbox, OI-45): server-side effects that must follow an appended org- or vault-log
// entry but are not part of it: the TK envelopes a grant or rotate references, and the access-mirror changes of the
// accounts it adds, removes or promotes. An operation persists its follow-ups in the client state before it uploads
// the entries, performs them after the upload and removes each one done; Resume completes the ones an interrupted
// operation left behind. An envelope is stored as sealed, because its hash is in the entry and a re-sealed envelope
// (HPKE is randomised) would not match.

// Follow-up kinds.
const (
	FollowEnvelope        = "envelope"         // PutVaultEnvelope(vault, target, entry.seq, payload)
	FollowMachineEnvelope = "machine-envelope" // PutMachineEnvelope(vault, target, entry.seq, payload)
	FollowVaultMember     = "vault-member"     // as vault-mirror, written before 05 RV-9; its role and entry do not matter
	FollowOrgMember       = "org-member"       // SetOrgMember(org, target, role)
	FollowVaultMirror     = "vault-mirror"     // SetVaultMember(vault, target (zero: every account), role in the log, last position of the log)
)

// Followup is one pending server-side effect of an appended entry (SH-9): the log and the entry it follows, its kind,
// the account or machine it concerns, the mirror role (org-member; "" removes) and the envelope (envelope kinds). A
// vault-mirror follows no entry (05 RV-9): it takes the role from the log when it is performed, and its entry is the last
// one of the log when it was staged.
type Followup struct {
	Log     logs.LogID `cbor:"log"`
	Entry   LogRef     `cbor:"entry"`
	Kind    string     `cbor:"kind"`
	Target  ID         `cbor:"target"`
	Role    string     `cbor:"role"`
	Payload []byte     `cbor:"payload,omitempty"`
}

// followKinds maps every follow-up kind to the log kind it follows, whether it carries an envelope and whether it may
// name a role.
var followKinds = map[string]struct {
	log      logs.Kind
	envelope bool
	role     bool
}{
	FollowEnvelope:        {logs.KindVault, true, false},
	FollowMachineEnvelope: {logs.KindVault, true, false},
	FollowVaultMember:     {logs.KindVault, false, true},
	FollowOrgMember:       {logs.KindOrg, false, true},
	FollowVaultMirror:     {logs.KindVault, false, false},
}

// ofMirror reports whether a follow-up settles the role of an account in the access mirror of a vault.
func ofMirror(f Followup) bool { return f.Log.Kind == logs.KindVault && !followKinds[f.Kind].envelope }

// checkOutbox validates the follow-ups of a decoded state: known kind, the log kind of the kind, an envelope exactly
// for the envelope kinds, and a role only where the kind has one.
func checkOutbox(fs []Followup) error {
	for _, f := range fs {
		k, ok := followKinds[f.Kind]
		if !ok {
			return ErrState
		}
		if f.Log.Kind != k.log {
			return ErrState
		}
		if (len(f.Payload) > 0) != k.envelope {
			return ErrState
		}
		if f.Role != "" && !k.role {
			return ErrState
		}
	}
	return nil
}

// same reports whether two follow-ups are equal.
func same(a, b Followup) bool {
	if a.Log != b.Log {
		return false
	}
	if a.Entry != b.Entry {
		return false
	}
	if a.Kind != b.Kind {
		return false
	}
	if a.Target != b.Target {
		return false
	}
	if a.Role != b.Role {
		return false
	}
	return bytes.Equal(a.Payload, b.Payload)
}

// without returns list without the first follow-up equal to f.
func without(list []Followup, f Followup) []Followup {
	for i := range list {
		if same(list[i], f) {
			return append(list[:i:i], list[i+1:]...)
		}
	}
	return list
}

// stage persists follow-ups before the entries they follow are uploaded (SH-9): they are added to the persisted state
// at once (persist), so that they survive a failure of the rest of the operation. The working copy of the operation does
// not get them: it replaces the persisted state only when the operation succeeded, that is when every follow-up was
// performed. One that is staged already is not added again; without a new one nothing is written.
func (e *Engine) stage(fs []Followup) error {
	fs = slices.DeleteFunc(slices.Clone(fs), func(f Followup) bool { return isStaged(e.st.Outbox, f) })
	if len(fs) == 0 {
		return nil
	}
	return e.persist(func(st *ClientState) { st.Outbox = append(st.Outbox, fs...) })
}

// isStaged reports whether list holds f, or for the mirror of a vault one that settles the same account.
func isStaged(list []Followup, f Followup) bool {
	return slices.ContainsFunc(list, func(g Followup) bool {
		if ofMirror(f) && ofMirror(g) {
			return f.Log == g.Log && f.Target == g.Target
		}
		return same(f, g)
	})
}

// save seals and stores a state. If it does not fit (CS-22), the copies of the org, vault and pinned account logs are
// left out of st, then the copy of the own account log: they are evidence for a fork (CS-13, CS-16), not needed to
// detect one. A state that is still too large is ErrStateTooLarge, and the stored one stays. A stored state that is
// not the one this engine read or wrote last is not replaced (CS-4a): ErrStateChanged.
func (e *Engine) save(st *ClientState) error {
	b, err := SealState(e.cfg.StateKey, st)
	if errors.Is(err, ErrStateTooLarge) {
		st.Copies = nil
		b, err = SealState(e.cfg.StateKey, st)
	}
	if errors.Is(err, ErrStateTooLarge) {
		st.AccountLog = nil
		b, err = SealState(e.cfg.StateKey, st)
	}
	if err != nil {
		return err
	}
	return e.file.Save(b)
}

// complete performs staged follow-ups in order. l is the log with the entries they follow. If another device changed the
// role of an account from a later position meanwhile, the server refuses the one from l (RV-9). That is ErrMirror, not a
// lost race for a log position (ErrConflict): the entry has landed, and running the operation again would undo what the
// other device did.
func (e *Engine) complete(ctx context.Context, l container, fs []Followup) error {
	for _, f := range fs {
		if err := e.perform(ctx, l, f); err != nil {
			return err
		}
	}
	return nil
}

// perform runs one follow-up against the server. Repeating one is harmless: a second envelope is ignored by its
// recipient (it looks envelopes up by the hash in the entry), mirror changes are idempotent. The role in a vault's mirror
// is the one after the last entry of l, whose position the server compares (RV-9).
func (e *Engine) perform(ctx context.Context, l container, f Followup) error {
	t := e.cfg.Transport
	var err error
	switch f.Kind {
	case FollowEnvelope:
		err = e.giveEnvelope(ctx, l.(*logs.VaultLog), f)
	case FollowMachineEnvelope:
		_, err = t.PutMachineEnvelope(ctx, f.Log.ID, f.Target, f.Entry.Seq, f.Payload)
	case FollowOrgMember:
		err = t.SetOrgMember(ctx, f.Log.ID, f.Target, f.Role)
	default: // the mirror of a vault (checkOutbox and the operations admit no other kind)
		v := l.(*logs.VaultLog)
		if f.Target == everyAccount {
			err = e.settle(ctx, v)
		} else {
			err = e.setMirror(ctx, v, f.Target, lastRole(v, f.Target))
		}
	}
	if errors.Is(err, ErrConflict) {
		return ErrMirror
	}
	return err
}

// giveEnvelope delivers a TK envelope. The server takes one only for an account with a role. If it refuses, the role was
// reset after the operation set it: by another admin that settled the mirror for the same position, or by this device while
// the server showed an older log. It is set to the one in l then, and the envelope sent once more.
func (e *Engine) giveEnvelope(ctx context.Context, l *logs.VaultLog, f Followup) error {
	put := func() error {
		_, err := e.cfg.Transport.PutVaultEnvelope(ctx, f.Log.ID, f.Target, f.Entry.Seq, f.Payload)
		return err
	}
	err := put()
	if !errors.Is(err, ErrForbidden) {
		return err
	}
	if err := e.setMirror(ctx, l, f.Target, lastRole(l, f.Target)); err != nil {
		return err
	}
	return put()
}

// Outbox returns the follow-ups that earlier operations left pending (SH-9).
func (e *Engine) Outbox() []Followup { return e.State().Outbox }

// Resume completes the follow-ups that interrupted operations left pending (SH-9, OI-45), in order. For each it syncs
// the log it follows (once per log) and decides by the validated copy: an entry in the copy has landed, so the
// follow-up is performed and removed, unless a later entry made it void (superseded); another entry at its position
// means the entry never landed (a lost race or a failed upload), so the follow-up is dropped; a copy that ends before
// the position keeps it. Nothing the server says about envelopes or memberships is trusted: only the validated log
// decides. A log that fails to sync, or a follow-up the server refuses, keeps its follow-ups; the other ones still
// complete, and the progress is persisted. The roles in a vault's mirror and the envelopes of its log do not hold each
// other back: an envelope that the server refuses must not keep the access of a removed account. A vault log that waits for the anchor of another account (AN-1) still gives
// away the envelopes of members it lists for certain (deliverable): the anchor may wait for exactly that envelope. The
// role of an account in a vault's mirror is set to the one in the copy, whether or not the entry landed (RV-9). It
// returns the number of follow-ups performed and the errors met.
func (e *Engine) Resume(ctx context.Context) (int, error) {
	n := 0
	var errs []error
	err := e.run(ctx, func(w *ClientState) error {
		copies := map[logs.LogID]container{}
		type lane struct {
			log    logs.LogID
			mirror bool
		}
		failed, waits := map[lane]bool{}, map[logs.LogID]error{}
		for _, f := range append([]Followup(nil), w.Outbox...) {
			at := lane{f.Log, ofMirror(f)}
			if failed[at] {
				continue
			}
			c, err := e.followCopy(ctx, w, copies, f.Log)
			if err != nil {
				failed[lane{f.Log, true}], failed[lane{f.Log, false}] = true, true
				errs = append(errs, err)
				continue
			}
			done, err := e.resumeOne(ctx, w, c, f)
			if errors.Is(err, logs.ErrAnchorPending) {
				waits[f.Log] = err // the envelopes after it may be deliverable
				continue
			}
			if err != nil {
				failed[at] = true
				errs = append(errs, err)
				continue
			}
			if done {
				n++
			}
		}
		for _, err := range waits {
			errs = append(errs, err)
		}
		return nil
	})
	return n, errors.Join(append(errs, err)...)
}

// followCopy returns the validated copy of the log a follow-up follows, synced once per Resume. The copy of a vault log
// that waits for an anchor itself (not for its org log, VL-7) is replayed with every served entry; one that holds
// entries of a superseded identity of the own account which this device did not validate before is refused as at a
// re-anchoring (servedVault, AN-2).
func (e *Engine) followCopy(ctx context.Context, w *ClientState, copies map[logs.LogID]container,
	id logs.LogID) (container, error) {
	if c, ok := copies[id]; ok {
		return c, nil
	}
	var c container
	if id.Kind == logs.KindOrg {
		o, err := e.syncOrg(ctx, w, id.ID)
		if err != nil {
			return nil, err
		}
		c = o
	} else {
		v := e.vault(id.ID)
		err := e.syncVaultLog(ctx, w, id.ID, v)
		c = v.log
		if errors.Is(err, logs.ErrAnchorPending) {
			c, err = e.servedVault(ctx, w, id.ID)
		}
		if err != nil {
			return nil, err
		}
	}
	copies[id] = c
	return c, nil
}

// superseded reports whether a later entry of the validated copy c made a follow-up void: an org role that is no longer
// the one its target holds, or an envelope for a principal that was removed since. The server refuses such an envelope for
// good, and it would hold back the envelopes of the others.
func superseded(c container, f Followup) bool {
	if o, ok := c.(*logs.OrgLog); ok {
		return mirrorRole(o, f.Target) != f.Role
	}
	return !active(c.(*logs.VaultLog), f.Target) // followCopy returns no other log
}

// deliverable reports whether an envelope may be sent although the vault log waits for an anchor (AN-1): the log lists
// its recipient in the state before the waiting entries, which may be used, and no later entry removed it.
func deliverable(v *logs.VaultLog, f Followup) bool {
	if r, _ := v.RoleAt(f.Target, v.Head()); r == logs.RoleNone {
		return false
	}
	return active(v, f.Target)
}

// resumeOne decides one follow-up by the validated copy c (see Resume) and reports whether it was performed. A
// membership follow-up that no longer matches the role in the copy is dropped: a later entry changed the role, and
// performing the old one would undo the mirror change that came with it. The mirror of a vault is settled by an admin only
// (resumeMirror). While the log waits for an anchor, only a deliverable envelope is decided (logs.ErrAnchorPending
// otherwise).
func (e *Engine) resumeOne(ctx context.Context, w *ClientState, c container, f Followup) (bool, error) {
	if ofMirror(f) {
		return e.resumeMirror(ctx, w, c.(*logs.VaultLog), f)
	}
	err := c.Contains(f.Entry)
	if errors.Is(err, logs.ErrFork) {
		w.Outbox = without(w.Outbox, f) // another entry holds the position: it never landed
	}
	if err != nil {
		return false, nil
	}
	if v, ok := c.(*logs.VaultLog); ok && v.Pending() != nil && !deliverable(v, f) {
		return false, v.Pending() // decided once the log may be used again
	}
	if superseded(c, f) {
		w.Outbox = without(w.Outbox, f)
		return false, nil
	}
	if err := e.perform(ctx, c, f); err != nil {
		return false, err
	}
	w.Outbox = without(w.Outbox, f)
	return true, nil
}

// resumeMirror sets the role of an account in the mirror of a vault to the one in the validated copy v (RV-9). An own
// account that is no admin any more cannot: whoever took that role away settles the mirror of every account. Entries that
// wait for an anchor count, as for the server: it cannot tell them from others, and the role may be the one of the very
// account that has to write the anchor.
func (e *Engine) resumeMirror(ctx context.Context, w *ClientState, v *logs.VaultLog, f Followup) (bool, error) {
	admin := lastRole(v, e.ownAccount()) == logs.RoleAdmin
	if admin {
		if err := e.perform(ctx, v, f); err != nil {
			return false, err
		}
	}
	w.Outbox = without(w.Outbox, f)
	return admin, nil
}
