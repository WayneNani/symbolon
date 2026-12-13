package replguard

import (
	"context"
	"log/slog"
	"time"
)

// DB is the guard's view of the primary (PG with the role repl_guard, or a fake in tests).
type DB interface {
	// Observe reads the setting, the current WAL position and the standby's row of pg_stat_replication.
	Observe(ctx context.Context, standby string) (Observation, error)
	// Degrade sets synchronous_standby_names to '' (ALTER SYSTEM) and reloads the configuration.
	Degrade(ctx context.Context) error
	// Restore sets synchronous_standby_names to FIRST 1 (standby) and reloads the configuration.
	Restore(ctx context.Context, standby string) error
}

// rewriteEvery is how often the state file is rewritten while nothing but its "updated" field changes.
const rewriteEvery = 5 * time.Second

// Guard runs the state machine against a database once per tick and records the result in the state file.
type Guard struct {
	DB      DB
	Params  Params
	Standby string // application_name of the standby
	// StatePath is the state file (writeState); empty: none.
	StatePath string
	Log       *slog.Logger
	// Now is the clock (time.Now when nil).
	Now func() time.Time

	state   State
	started bool
	written fileState // the last content written, "updated" excluded
	lastW   time.Time // when the state file was last written
}

// Run handles one tick per value received on ticks until ctx ends.
func (g *Guard) Run(ctx context.Context, ticks <-chan time.Time) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticks:
			g.Tick(ctx)
		}
	}
}

// Tick observes the primary once, applies the state machine and performs its action. An observation error changes
// nothing: the guard keeps its mode and its timers and tries again on the next tick. A failed action keeps the
// previous state, so the next tick tries it again.
func (g *Guard) Tick(ctx context.Context) {
	o, err := g.DB.Observe(ctx, g.Standby)
	if err != nil {
		if ctx.Err() == nil {
			g.Log.WarnContext(ctx, "replication guard cannot observe the primary", "err", err)
		}
		return
	}
	now := g.now()
	if !g.started {
		g.state, g.started = Start(o, now), true
		g.Log.InfoContext(ctx, "replication guard started", "mode", string(g.state.Mode), "standby", g.Standby,
			"lsn", o.Current.String())
		g.record(ctx, now)
		return
	}
	next, act := g.Params.Step(g.state, o, now)
	if !g.act(ctx, act, next) {
		return
	}
	g.state = next
	g.record(ctx, now)
}

// act performs and logs an action; false when it failed.
func (g *Guard) act(ctx context.Context, act Action, next State) bool {
	switch act {
	case ActionDegrade:
		if err := g.DB.Degrade(ctx); err != nil {
			g.Log.ErrorContext(ctx, "replication guard cannot switch to asynchronous replication", "err", err)
			return false
		}
		g.Log.WarnContext(ctx, "replication degraded", "standby", g.Standby, "lsn", next.LSN.String(),
			"timeout", g.Params.Timeout.String())
	case ActionRestore:
		if err := g.DB.Restore(ctx, g.Standby); err != nil {
			g.Log.ErrorContext(ctx, "replication guard cannot switch to synchronous replication", "err", err)
			return false
		}
		g.Log.InfoContext(ctx, "replication restoring", "standby", g.Standby, "lsn", next.LSN.String())
	case ActionSynced:
		g.Log.InfoContext(ctx, "replication synchronous", "standby", g.Standby, "lsn", next.LSN.String())
	case ActionAdopted:
		g.Log.WarnContext(ctx, "synchronous_standby_names changed outside the replication guard",
			"mode", string(next.Mode))
	default:
	}
	return true
}

// record writes the state file when its content changed or rewriteEvery has passed since the last write.
func (g *Guard) record(ctx context.Context, now time.Time) {
	if g.StatePath == "" {
		return
	}
	f := fileState{Mode: string(g.state.Mode), Since: stamp(g.state.Since), LSN: g.state.LSN.String()}
	if f == g.written {
		if now.Sub(g.lastW) < rewriteEvery {
			return
		}
	}
	f.Updated = stamp(now)
	if err := writeState(g.StatePath, f); err != nil {
		g.Log.ErrorContext(ctx, "replication guard cannot write its state file", "err", err)
		return
	}
	f.Updated = ""
	g.written, g.lastW = f, now
}

func (g *Guard) now() time.Time {
	if g.Now == nil {
		return time.Now()
	}
	return g.Now()
}
