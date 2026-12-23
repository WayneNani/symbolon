package sync

import "github.com/WayneNani/symbolon/core/logs"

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
