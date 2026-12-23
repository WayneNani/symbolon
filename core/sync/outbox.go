package sync

import (
	"bytes"
	"context"
	"errors"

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
	FollowVaultMember     = "vault-member"     // SetVaultMember(vault, target, role)
	FollowOrgMember       = "org-member"       // SetOrgMember(org, target, role)
)

// Followup is one pending server-side effect of an appended entry (SH-9): the log and the entry it follows, its kind,
// the account or machine it concerns, the mirror role (mirror kinds; "" removes) and the envelope (envelope kinds).
type Followup struct {
	Log     logs.LogID `cbor:"log"`
	Entry   LogRef     `cbor:"entry"`
	Kind    string     `cbor:"kind"`
	Target  ID         `cbor:"target"`
	Role    string     `cbor:"role"`
	Payload []byte     `cbor:"payload,omitempty"`
}

// followKinds maps every follow-up kind to the log kind it follows and whether it carries an envelope.
var followKinds = map[string]struct {
	log      logs.Kind
	envelope bool
}{
	FollowEnvelope:        {logs.KindVault, true},
	FollowMachineEnvelope: {logs.KindVault, true},
	FollowVaultMember:     {logs.KindVault, false},
	FollowOrgMember:       {logs.KindOrg, false},
}

// checkOutbox validates the follow-ups of a decoded state: known kind, the log kind of the kind, an envelope exactly
// for the envelope kinds and no role on them.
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
		if k.envelope {
			if f.Role != "" {
				return ErrState
			}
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
// at once (one state write, CS-4), so that they survive a failure of the rest of the operation. The working copy of
// the operation does not get them: it replaces the persisted state only when the operation succeeded, that is when
// every follow-up was performed.
func (e *Engine) stage(fs []Followup) error {
	st := e.st.clone()
	st.Outbox = append(st.Outbox, fs...)
	st.Counter++
	if err := e.save(st); err != nil {
		return err
	}
	e.st = st
	return nil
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

// complete performs staged follow-ups in order.
func (e *Engine) complete(ctx context.Context, fs []Followup) error {
	for _, f := range fs {
		if err := e.perform(ctx, f); err != nil {
			return err
		}
	}
	return nil
}

// perform runs one follow-up against the server. Repeating one is harmless: a second envelope is ignored by its
// recipient (it looks envelopes up by the hash in the entry), mirror changes are idempotent.
func (e *Engine) perform(ctx context.Context, f Followup) error {
	t := e.cfg.Transport
	var err error
	switch f.Kind {
	case FollowEnvelope:
		_, err = t.PutVaultEnvelope(ctx, f.Log.ID, f.Target, f.Entry.Seq, f.Payload)
	case FollowMachineEnvelope:
		_, err = t.PutMachineEnvelope(ctx, f.Log.ID, f.Target, f.Entry.Seq, f.Payload)
	case FollowVaultMember:
		err = t.SetVaultMember(ctx, f.Log.ID, f.Target, f.Role)
	default: // FollowOrgMember (checkOutbox and the operations admit no other kind)
		err = t.SetOrgMember(ctx, f.Log.ID, f.Target, f.Role)
	}
	return err
}

// Outbox returns the follow-ups that earlier operations left pending (SH-9).
func (e *Engine) Outbox() []Followup { return e.State().Outbox }

// Resume completes the follow-ups that interrupted operations left pending (SH-9, OI-45), in order. For each it syncs
// the log it follows (once per log) and decides by the validated copy: an entry in the copy has landed, so the
// follow-up is performed and removed; another entry at its position means the entry never landed (a lost race or a
// failed upload), so the follow-up is dropped; a copy that ends before the position keeps it. Nothing the server says
// about envelopes or memberships is trusted: only the validated log decides. A log that fails to sync, or a
// follow-up the server refuses, keeps its follow-ups; the other ones still complete, and the progress is persisted.
// It returns the number of follow-ups performed and the errors met.
func (e *Engine) Resume(ctx context.Context) (int, error) {
	n := 0
	var errs []error
	err := e.run(ctx, func(w *ClientState) error {
		copies := map[logs.LogID]container{}
		failed := map[logs.LogID]bool{}
		for _, f := range append([]Followup(nil), w.Outbox...) {
			if failed[f.Log] {
				continue
			}
			c, err := e.followCopy(ctx, w, copies, f.Log)
			if err != nil {
				failed[f.Log] = true
				errs = append(errs, err)
				continue
			}
			done, err := e.resumeOne(ctx, w, c, f)
			if err != nil {
				failed[f.Log] = true
				errs = append(errs, err)
				continue
			}
			if done {
				n++
			}
		}
		return nil
	})
	return n, errors.Join(append(errs, err)...)
}

// followCopy returns the validated copy of the log a follow-up follows, synced once per Resume.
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
		if err := e.syncVaultLog(ctx, w, id.ID, v); err != nil {
			return nil, err
		}
		c = v.log
	}
	copies[id] = c
	return c, nil
}

// superseded reports whether a mirror change (membership kinds) no longer matches the role its target holds at the end
// of the validated copy c. Envelopes belong to their entry and stay.
func superseded(c container, f Followup) bool {
	if followKinds[f.Kind].envelope {
		return false
	}
	if o, ok := c.(*logs.OrgLog); ok {
		return mirrorRole(o, f.Target) != f.Role
	}
	v := c.(*logs.VaultLog) // followCopy returns no other log
	r, _ := v.RoleAt(f.Target, v.Head())
	return string(r) != f.Role
}

// resumeOne decides one follow-up by the validated copy c (see Resume) and reports whether it was performed. A
// membership follow-up that no longer matches the role in the copy is dropped: a later entry changed the role, and
// performing the old one would undo the mirror change that came with it.
func (e *Engine) resumeOne(ctx context.Context, w *ClientState, c container, f Followup) (bool, error) {
	err := c.Contains(f.Entry)
	if errors.Is(err, logs.ErrFork) {
		w.Outbox = without(w.Outbox, f) // another entry holds the position: it never landed
	}
	if err != nil {
		return false, nil
	}
	if superseded(c, f) {
		w.Outbox = without(w.Outbox, f)
		return false, nil
	}
	if err := e.perform(ctx, f); err != nil {
		return false, err
	}
	w.Outbox = without(w.Outbox, f)
	return true, nil
}
