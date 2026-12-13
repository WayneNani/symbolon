// Package replguard keeps synchronous streaming replication of the Symbolon database from blocking writes for long.
// The primary commits only after the synchronous standby has flushed the commit record, so a failover never loses
// an acknowledged write (clients treat such a loss as a server rollback, spec/03 FR-2). When the standby stops
// confirming, every write waits; the guard then switches the primary to asynchronous replication after a timeout
// and back to synchronous once the standby has caught up. The state file it writes says whether the standby holds
// every committed transaction ("sync") or may lack some ("degraded", "restoring"): an operator promotes the standby
// only in "sync".
//
// The decision logic is a pure state machine (Params.Step) without I/O; Guard runs it against a DB (the pgx adapter
// PG, or a fake in tests) and writes the state file.
//
// Not supported: an example in server/contrib/postgres-replication (README.md there), not part of Symbolon's
// releases, without a compatibility promise and outside the project's security reviews and formal models.
package replguard

import "time"

// Mode is the replication mode as the guard sees it.
type Mode string

// The three modes.
const (
	// ModeSync: synchronous_standby_names names the standby, and the standby has confirmed every transaction since
	// the guard last switched to synchronous (or since the guard started with a non-empty setting).
	ModeSync Mode = "sync"
	// ModeDegraded: synchronous_standby_names is empty; the standby may lack committed transactions.
	ModeDegraded Mode = "degraded"
	// ModeRestoring: the guard has set synchronous_standby_names again, but the standby has not yet confirmed the
	// WAL position from which on every commit waits for it.
	ModeRestoring Mode = "restoring"
)

// Defaults of the hysteresis before switching back to synchronous.
const (
	// DefaultCatchUp is how long the standby must stay streaming and caught up before the guard restores sync.
	DefaultCatchUp = 5 * time.Second
	// DefaultMaxLag is the largest flush lag (bytes of WAL) that counts as caught up.
	DefaultMaxLag = 16 << 20
)

// Standby is the standby's row in pg_stat_replication.
type Standby struct {
	State     string // e.g. "streaming", "catchup", "startup"
	SyncState string // "sync", "async", "potential", "quorum"
	Flush     LSN    // flush_lsn; zero when Postgres reports none
}

// Observation is what the guard sees on the primary in one tick.
type Observation struct {
	Names   string   // synchronous_standby_names as the guard's session sees it
	Current LSN      // pg_current_wal_lsn()
	Standby *Standby // nil when the standby is not connected
}

// Action is what the guard must do after a step.
type Action int

// The actions of Params.Step.
const (
	// ActionNone: nothing to do.
	ActionNone Action = iota
	// ActionDegrade: set synchronous_standby_names to '' and reload.
	ActionDegrade
	// ActionRestore: set synchronous_standby_names to FIRST 1 (standby) and reload.
	ActionRestore
	// ActionSynced: the standby holds every committed transaction again (restoring became sync); log only.
	ActionSynced
	// ActionAdopted: synchronous_standby_names was changed outside the guard; the guard adopted the new setting
	// as on start-up. Log only.
	ActionAdopted
)

// State is the guard's memory between ticks. The zero time means "not set".
type State struct {
	Mode  Mode
	Since time.Time // when the guard entered Mode
	// LSN: in sync the position at which sync began (or the current one at start-up), in degraded the position at
	// the switch, in restoring the position the standby must flush before the mode becomes sync.
	LSN LSN
	// Unhealthy is the first observation since the last healthy one in which the standby did not confirm (sync and
	// restoring; restoring starts with the restore time).
	Unhealthy time.Time
	// CaughtUp is the first observation since the last lagging one in which the standby was caught up (degraded).
	CaughtUp time.Time
	// Confirmed: in restoring, the standby has been seen as synchronous once and LSN was raised to the WAL position
	// of that observation, after which every commit waits for the standby.
	Confirmed bool
	// Acted is when the guard last changed the setting. Until Timeout has passed, a setting that does not match
	// Mode is taken as the reload not yet visible to the guard's session rather than as an outside change.
	Acted time.Time
}

// Params are the guard's thresholds.
type Params struct {
	Timeout time.Duration // unconfirmed this long → degrade
	CatchUp time.Duration // caught up this long → restore
	MaxLag  uint64        // caught up: flush lag at most this many bytes
}

// Start derives the state at start-up from the current setting: non-empty is sync with a fresh timer, empty is
// degraded. A state file from an earlier run is not consulted.
func Start(o Observation, now time.Time) State {
	if o.Names == "" {
		return State{Mode: ModeDegraded, Since: now, LSN: o.Current}
	}
	return State{Mode: ModeSync, Since: now, LSN: o.Current}
}

// Step decides on one observation made at now. It has no side effects: the caller performs the returned action and
// keeps the returned state only if the action succeeded.
func (p Params) Step(s State, o Observation, now time.Time) (State, Action) {
	if p.drifted(s, o, now) {
		return Start(o, now), ActionAdopted
	}
	switch s.Mode {
	case ModeDegraded:
		return p.stepDegraded(s, o, now)
	case ModeRestoring:
		return p.stepRestoring(s, o, now)
	default:
		return p.stepSync(s, o, now)
	}
}

// drifted reports a setting that contradicts the mode once the guard's own last change had time to show.
func (p Params) drifted(s State, o Observation, now time.Time) bool {
	if now.Sub(s.Acted) < p.Timeout {
		return false
	}
	return (s.Mode == ModeDegraded) != (o.Names == "")
}

func (p Params) stepSync(s State, o Observation, now time.Time) (State, Action) {
	if healthy(o) {
		s.Unhealthy = time.Time{}
		return s, ActionNone
	}
	return p.unhealthy(s, o, now)
}

func (p Params) stepRestoring(s State, o Observation, now time.Time) (State, Action) {
	if !healthy(o) {
		return p.unhealthy(s, o, now)
	}
	s.Unhealthy = time.Time{}
	if !s.Confirmed {
		// The first synchronous observation: from its WAL position on, every commit waits for the standby.
		s.Confirmed = true
		s.LSN = max(s.LSN, o.Current)
		return s, ActionNone
	}
	if o.Standby.Flush < s.LSN {
		return s, ActionNone
	}
	return State{Mode: ModeSync, Since: now, LSN: s.LSN, Acted: s.Acted}, ActionSynced
}

// unhealthy starts or checks the timer of an unconfirmed standby and degrades when it ran out.
func (p Params) unhealthy(s State, o Observation, now time.Time) (State, Action) {
	if s.Unhealthy.IsZero() {
		s.Unhealthy = now
	}
	if now.Sub(s.Unhealthy) < p.Timeout {
		return s, ActionNone
	}
	return State{Mode: ModeDegraded, Since: now, LSN: o.Current, Acted: now}, ActionDegrade
}

func (p Params) stepDegraded(s State, o Observation, now time.Time) (State, Action) {
	if !p.caughtUp(o) {
		s.CaughtUp = time.Time{}
		return s, ActionNone
	}
	if s.CaughtUp.IsZero() {
		s.CaughtUp = now
	}
	if now.Sub(s.CaughtUp) < p.CatchUp {
		return s, ActionNone
	}
	return State{Mode: ModeRestoring, Since: now, LSN: o.Current, Unhealthy: now, Acted: now}, ActionRestore
}

// healthy: the standby is connected, streaming and the synchronous one.
func healthy(o Observation) bool {
	if o.Standby == nil {
		return false
	}
	if o.Standby.State != "streaming" {
		return false
	}
	return o.Standby.SyncState == "sync"
}

// caughtUp: the standby is connected, streaming, reports a flush position and lags at most MaxLag behind.
func (p Params) caughtUp(o Observation) bool {
	if o.Standby == nil {
		return false
	}
	if o.Standby.State != "streaming" {
		return false
	}
	if o.Standby.Flush == 0 {
		return false
	}
	// flush ahead of current (it cannot be on a primary) counts as caught up; no overflow below 2^64 - MaxLag
	return uint64(o.Current) <= uint64(o.Standby.Flush)+p.MaxLag
}
