package sync

import (
	"errors"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

// LimitState lowers the size bounds of the client state (CS-22) for a test and returns a function that restores them.
func LimitState(limit, reserve int) (restore func()) {
	l, r := stateLimit, stateReserve
	stateLimit, stateReserve = limit, reserve
	return func() { stateLimit, stateReserve = l, r }
}

// Idle reports whether no operation is in progress: outside one, the engine fetches nothing and holds no context.
func (e *Engine) Idle() bool { return e.call == nil }

// Removes reports whether the entry takes write from account or releases it (Authority.Writer, 04 HD-3).
func Removes(v *logs.VaultLog, e *logs.Entry, account ID) bool { return removes(v, e, account) }

// Hold stores a key unchecked: what is left of an epoch that a fork resolution replaced.
func (k *Keyring) Hold(vault ID, epoch uint64, tk crypto.Secret) { k.put(vault, epoch, tk) }

// Hear keeps a reported position of a vault and an org with the returned id that the engine has not read (floor).
func Hear(e *Engine) ID {
	h := LogHWM{ID: logs.NewID(), HWM: LogRef{Seq: 5, Hash: Hash{1}}}
	must(0, errors.Join(floor(&e.st.Logs.Vaults, h), floor(&e.st.Logs.Orgs, h)))
	return h.ID
}
