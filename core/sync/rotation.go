package sync

import (
	"context"
	"errors"
	"slices"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

// Vault rotations (05 §9, §6 step 5): a revocation with its rotation, the re-anchoring rotation of AN-2 and the
// completion of a rotation that an interrupted operation left out (05 RV-7).

// ErrRotationPending: a principal was removed from the vault, but the rotation to a new vault key is missing (VL-4,
// VL-8), and the own account is an admin that can append it (CompleteVaultRotation). Until then the engine writes no
// new revisions into the vault (05 RV-7).
var ErrRotationPending = errors.New("sync: the vault key must be rotated first: a removal from the vault is not complete")

// Revoke removes principals (accounts or machines) from a vault (05 §9): one revoke per principal and, in the same
// operation, a rotate to a fresh TK (VL-4, VL-5, VL-8) whose envelopes go to every remaining principal except the
// own account, sealed to its current identity (machines: the bundle of their grant). The new TK goes into the own
// keyring (TK-2); the server-side membership of removed accounts is dropped last. It returns the items the removed
// principals could read: the accepted items of the vault, which should be changed (05 §9 step 3, G7 covers only new
// data). Before rotating, the vault log is checked as for RotateVault (AN-2).
//
// A principal that an interrupted run already removed is not revoked again; the rotation is completed (RV-7). If
// another admin appended an entry in between (ErrConflict), for example the rotation for this very removal, the
// operation runs once more on the new log and only appends what is still missing.
func (e *Engine) Revoke(ctx context.Context, d *account.Device, vault ID, principals []ID) ([]items.ID, error) {
	if len(principals) == 0 {
		return nil, ErrInvalid
	}
	err := e.run(ctx, func(w *ClientState) error { return e.rotate(ctx, w, d, vault, principals) })
	if errors.Is(err, ErrConflict) {
		err = e.run(ctx, func(w *ClientState) error { return e.revokeRest(ctx, w, d, vault, principals) })
	}
	if err != nil {
		return nil, err
	}
	var out []items.ID
	for _, t := range e.vault(vault).state.Triples() {
		out = append(out, t.Item)
	}
	return out, nil
}

// revokeRest continues a revocation after a lost race: principals that are no longer active need no revoke, and a log
// that needs neither a revoke nor a rotate is only synced.
func (e *Engine) revokeRest(ctx context.Context, w *ClientState, d *account.Device, vault ID, principals []ID) error {
	v := e.vault(vault)
	if err := e.syncVaultLog(ctx, w, vault, v); err != nil {
		return err
	}
	l := e.vault(vault).log
	rest := slices.DeleteFunc(slices.Clone(principals), func(p ID) bool { return !active(l, p) })
	if len(rest) > 0 {
		return e.rotate(ctx, w, d, vault, rest)
	}
	if l.RotationPending() {
		return e.rotate(ctx, w, d, vault, nil)
	}
	return nil
}

// active reports whether p is a principal of the vault after the last entry of the log.
func active(l *logs.VaultLog, p ID) bool {
	return slices.ContainsFunc(l.Active(), func(pr *logs.VaultPrincipal) bool { return pr.ID == p })
}

// RotateVault rotates a vault the own account administers without removing anyone: the re-anchoring of 05 §6 step 5
// (AN-2) after the own account rotated, or a scheduled rotation. The served vault log is checked against the
// high-water mark validated before (rollback, fork) and must not contain entries signed with a superseded identity of
// the own account after it (logs.ErrStaleIdentity: possible forgeries by a removed authority are shown, not anchored).
func (e *Engine) RotateVault(ctx context.Context, d *account.Device, vault ID) error {
	return e.run(ctx, func(w *ClientState) error { return e.rotate(ctx, w, d, vault, nil) })
}

// OwesRotation reports whether a rotation is pending in the engine's copy of a vault log (VL-4: a removal or a fork
// resolution without its rotate) and whether the own account is an admin, which completes it (CompleteVaultRotation).
// The personal vault has a pending rotation while it lies behind the personal epoch of the account log (AL-6): an
// authority removed from the account still holds its key.
func (e *Engine) OwesRotation(vault ID) (pending, own bool) {
	l := e.vault(vault).log
	if vault == e.personalVault() {
		if l.Len() == 0 {
			return false, false // not synced yet
		}
		p := logs.PersonalRotationPending(e.cfg.Account.Log(), l)
		return p, p
	}
	if !l.RotationPending() {
		return false, false
	}
	r, _ := l.RoleAt(e.ownAccount(), l.Head())
	return true, r == logs.RoleAdmin
}

// CompleteVaultRotation appends the rotate that an interrupted removal left out (VL-4, VL-8, 05 RV-7), as RotateVault,
// and drops the server-side membership of the accounts removed since the last rotate again (the device that removed
// them may never come back). It syncs the vault log first and does nothing when no rotation is pending or the own
// account is no admin. If another admin rotates at the same time (ErrConflict), the new log decides: usually nothing
// is left to do. For the personal vault it appends the rotate that a rotation of the own account demands (AL-6) when
// the device that rotated never uploaded it (05 RB-6, account.Device.CompletePersonalRotation); d needs the current AK
// and identity. It reports whether this call appended the rotate.
func (e *Engine) CompleteVaultRotation(ctx context.Context, d *account.Device, vault ID) (bool, error) {
	complete := e.completeVaultRotation
	if vault == e.personalVault() {
		complete = e.completePersonalRotation
	}
	done, err := complete(ctx, d, vault)
	if errors.Is(err, ErrConflict) {
		return complete(ctx, d, vault)
	}
	return done, err
}

func (e *Engine) completeVaultRotation(ctx context.Context, d *account.Device, vault ID) (bool, error) {
	done := false
	err := e.run(ctx, func(w *ClientState) error {
		if err := e.syncVaultLog(ctx, w, vault, e.vault(vault)); err != nil {
			return err
		}
		if _, own := e.OwesRotation(vault); !own {
			return nil
		}
		done = true
		return e.rotate(ctx, w, d, vault, nil)
	})
	if err != nil {
		return false, err
	}
	return done, nil
}

// completePersonalRotation works on the served log, checked as for RotateVault (AN-2): until the rotate is there, the
// personal vault may wait for it as its anchor (AN-1), so that it does not sync.
func (e *Engine) completePersonalRotation(ctx context.Context, d *account.Device, pv ID) (bool, error) {
	done := false
	err := e.run(ctx, func(w *ClientState) error {
		scratch, err := e.servedVault(ctx, w, pv)
		if err != nil {
			return err
		}
		if !logs.PersonalRotationPending(d.Log(), scratch) {
			return nil
		}
		out, err := d.CompletePersonalRotation(scratch)
		if err != nil {
			return err
		}
		if err := e.putKeyring(ctx, out.Blobs[0]); err != nil {
			return err
		}
		done = true
		return e.upload(ctx, w, pv, out.Vault, nil)
	})
	if err != nil {
		return false, err
	}
	return done, nil
}

// rotate appends revoke entries for principals and a rotate (see Revoke and RotateVault).
func (e *Engine) rotate(ctx context.Context, w *ClientState, d *account.Device, vault ID, principals []ID) error {
	identity, err := writerOf(d)
	if err != nil {
		return err
	}
	scratch, err := e.servedVault(ctx, w, vault)
	if err != nil {
		return err
	}
	orgRef := e.replayedOrgRef(scratch)
	resumed := scratch.RevokedSinceRotate()
	var entries []*logs.Entry
	for _, p := range principals {
		if slices.ContainsFunc(resumed, func(en *logs.Entry) bool { return logs.RevokedPrincipal(en) == p }) {
			continue // removed by a run that broke off before its rotate
		}
		en := e.nextEntry(scratch, logs.TypeRevoke, logs.RevokeBody{Principal: p}, orgRef, identity)
		if err := scratch.Append(en); err != nil {
			return err
		}
		entries = append(entries, en)
	}
	removed := removals(scratch, vault, append(resumed, entries...))
	tk, epoch := newTK(), scratch.LastEpoch()+1
	refs, fs, err := e.rotateEnvelopes(scratch, identity, vault, epoch, tk)
	if err != nil {
		return err
	}
	rot := e.nextEntry(scratch, logs.TypeRotate, logs.VaultRotateBody{Epoch: epoch, TKCommit: logs.TKCommit(vault, epoch, tk),
		Envelopes: refs}, orgRef, identity)
	if err := scratch.Append(rot); err != nil {
		return err
	}
	for i := range fs {
		fs[i].Entry = rot.Ref()
	}
	wrap := must(d.KeyringWrap(scratch, epoch, tk)) // writerOf checked the device; the TK matches the rotate
	// The keyring wrap first (see CreateVault), then the entries, then the envelopes, then the mirror memberships of
	// removed accounts are dropped (RV-1).
	if err := e.putKeyring(ctx, wrap); err != nil {
		return err
	}
	if err := e.upload(ctx, w, vault, append(entries, rot), append(fs, removed...)); err != nil {
		return err
	}
	e.keys.put(vault, epoch, tk)
	return nil
}

// removals returns the follow-ups that drop the mirror memberships of the accounts named by revoke entries of scratch
// (RV-1). A machine has none.
func removals(scratch *logs.VaultLog, vault ID, revokes []*logs.Entry) []Followup {
	var out []Followup
	for _, en := range revokes {
		p := logs.RevokedPrincipal(en)
		if pr, _ := scratch.Principal(p); pr.Principal.Account != nil {
			out = append(out, Followup{Log: vaultLog(vault), Entry: en.Ref(), Kind: FollowVaultMember, Target: p})
		}
	}
	return out
}
