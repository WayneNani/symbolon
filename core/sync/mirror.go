package sync

import (
	"context"
	"errors"
	"slices"

	"github.com/WayneNani/symbolon/core/logs"
)

// The server's access mirror and the vault log (05 RV-9). The server stores an entry that names the end of the head
// chain only while the chain ends there, so an account that keeps writing could hold up its own removal for good. An
// operation that removes an account therefore first takes its right to write in the mirror (disarm). The log may never
// say so: the operation can fail or break off. A grant raises the role before its entry, with the same question. The
// follow-ups that both stage before set the mirror to what the log says, whatever became of the operation. Every rotate
// and every fork resolution settles the whole mirror (everyAccount): a former admin and a device that was removed cannot
// perform the follow-ups they still have, and nobody else knows of them. An account rotates its vaults after it removed a
// device (05 §6 step 5).

// lastRole returns the role of a principal after the last entry of a log, also in a part that waits for an anchor.
func lastRole(l *logs.VaultLog, id ID) logs.Role {
	p, ok := l.Principal(id)
	if !ok {
		return logs.RoleNone
	}
	return p.RoleAt(l.Len() - 1)
}

// everyAccount as the target of a follow-up for the mirror of a vault stands for the whole mirror.
var everyAccount ID

// maxStrays bounds how many accounts one run takes out of a mirror: the server states them.
const maxStrays = 256

// settle sets the role of every account the vault ever had to the one in the log, and takes away the ones the server has
// for accounts that the log never named: an admin can set them without an entry, or its grant broke off before it. The
// own account comes last: it needs its role for the others. What the server lists can only take access away.
func (e *Engine) settle(ctx context.Context, l *logs.VaultLog) error {
	own := e.ownAccount()
	for _, id := range l.Accounts() {
		if id == own {
			continue
		}
		if err := e.setMirror(ctx, l, id, lastRole(l, id)); err != nil {
			return err
		}
	}
	listed, err := e.cfg.Transport.ListVaultMembers(ctx, l.Vault())
	if err != nil {
		return err
	}
	strays := slices.DeleteFunc(listed, func(m Membership) bool { _, named := l.Principal(m.ID); return named })
	for _, m := range strays[:min(len(strays), maxStrays)] {
		if err := e.setMirror(ctx, l, m.ID, logs.RoleNone); err != nil {
			return err
		}
	}
	if len(strays) > maxStrays {
		return ErrMirror // the next run goes on
	}
	return e.setMirror(ctx, l, own, lastRole(l, own))
}

// mirrorOf returns the follow-up that settles the mirror for one account, or for everyAccount.
func mirrorOf(l *logs.VaultLog, id ID) Followup {
	return Followup{Log: vaultLog(l.Vault()), Entry: lastRef(l), Kind: FollowVaultMirror, Target: id}
}

// disarm stages the follow-ups and then lowers every target that may write to read in the mirror, except the own
// account, which would lose the right to append the entry. It reports whether it lowered one.
func (e *Engine) disarm(ctx context.Context, l *logs.VaultLog, targets []ID, follow []Followup) (bool, error) {
	armed := slices.DeleteFunc(slices.Clone(targets), func(id ID) bool {
		return id == e.ownAccount() || !canWrite(lastRole(l, id))
	})
	if len(armed) == 0 {
		return false, nil
	}
	if err := e.stage(follow); err != nil {
		return false, err
	}
	for _, id := range armed {
		if err := e.setMirror(ctx, l, id, logs.RoleRead); err != nil {
			return false, err
		}
	}
	return true, nil
}

// setMirror sets a role that comes from the log l in the mirror (ErrConflict if the server holds one from a later
// position). An account that the server does not take as a member any more (it was deleted, or it left the org) has no
// access there, which is less than the log says and nothing an admin can change: that is no failure. The server gives the
// same answer to a caller who may not set roles, so a refusal counts only if setting the own role works.
func (e *Engine) setMirror(ctx context.Context, l *logs.VaultLog, id ID, role logs.Role) error {
	t, at := e.cfg.Transport, l.Len()-1
	err := t.SetVaultMember(ctx, l.Vault(), id, string(role), at)
	if !errors.Is(err, ErrForbidden) || role == logs.RoleNone {
		return err
	}
	own := e.ownAccount()
	if t.SetVaultMember(ctx, l.Vault(), own, string(lastRole(l, own)), at) != nil {
		return err
	}
	return nil
}
