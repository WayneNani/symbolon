package sync

import (
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

// LimitState lowers the size bounds of the client state (CS-22) for a test and returns a function that restores them.
func LimitState(limit, reserve int) (restore func()) {
	l, r := stateLimit, stateReserve
	stateLimit, stateReserve = limit, reserve
	return func() { stateLimit, stateReserve = l, r }
}

// Superseded reports whether a follow-up of a vault log is dropped by Resume because the role changed later.
func Superseded(l *logs.VaultLog, f Followup) bool { return superseded(l, f) }

// Idle reports whether no operation is in progress: outside one, the engine fetches nothing and holds no context.
func (e *Engine) Idle() bool { return e.call == nil }

// Removes reports whether the entry takes write from account or releases it (Authority.Writer, 04 HD-3).
func Removes(v *logs.VaultLog, e *logs.Entry, account ID) bool { return removes(v, e, account) }

// Hold stores a key unchecked: what is left of an epoch that a fork resolution replaced.
func (k *Keyring) Hold(vault ID, epoch uint64, tk crypto.Secret) { k.put(vault, epoch, tk) }
