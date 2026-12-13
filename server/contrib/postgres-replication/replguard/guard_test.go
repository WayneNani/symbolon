package replguard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeDB returns the queued observations in order and records the actions.
type fakeDB struct {
	obs        []Observation
	obsErr     error
	degradeErr error
	restoreErr error
	actions    []string
}

func (f *fakeDB) Observe(_ context.Context, standby string) (Observation, error) {
	if standby != "symbolon_standby" {
		return Observation{}, errors.New("wrong standby")
	}
	if f.obsErr != nil {
		return Observation{}, f.obsErr
	}
	o := f.obs[0]
	f.obs = f.obs[1:]
	return o, nil
}

func (f *fakeDB) Degrade(context.Context) error {
	f.actions = append(f.actions, "degrade")
	return f.degradeErr
}

func (f *fakeDB) Restore(_ context.Context, standby string) error {
	f.actions = append(f.actions, "restore "+standby)
	return f.restoreErr
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newGuard(t *testing.T, db *fakeDB) (*Guard, *clock, *bytes.Buffer, string) {
	t.Helper()
	var logs bytes.Buffer
	c := &clock{t: t0}
	path := filepath.Join(t.TempDir(), "state.json")
	g := &Guard{DB: db, Params: params, Standby: "symbolon_standby", StatePath: path, Now: c.now,
		Log: slog.New(slog.NewJSONHandler(&logs, nil))}
	return g, c, &logs, path
}

func readState(t *testing.T, path string) fileState {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f fileState
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

// TestGuardCycle: start in sync, degrade after the timeout, restore after catching up, synchronous again.
func TestGuardCycle(t *testing.T) {
	db := &fakeDB{}
	g, c, logs, path := newGuard(t, db)
	ctx := context.Background()
	step := func(d time.Duration, o Observation) {
		t.Helper()
		c.t = at(d)
		db.obs = append(db.obs, o)
		g.Tick(ctx)
	}
	step(0, obs(names, 0x100, syncRow(0x100)))
	if f := readState(t, path); f != (fileState{Mode: "sync", Since: "2026-12-12T10:00:00Z", LSN: "0/100",
		Updated: "2026-12-12T10:00:00Z"}) {
		t.Fatalf("start: %+v", f)
	}
	step(time.Second, obs(names, 0x200, nil))
	step(8*time.Second, obs(names, 0x300, nil))
	if f := readState(t, path); f.Mode != "degraded" || f.LSN != "0/300" || f.Since != "2026-12-12T10:00:08Z" {
		t.Fatalf("degraded: %+v", f)
	}
	step(9*time.Second, obs("", 0x400, asyncRow(0x400)))
	step(14*time.Second, obs("", 0x500, asyncRow(0x500)))
	if f := readState(t, path); f.Mode != "restoring" || f.LSN != "0/500" {
		t.Fatalf("restoring: %+v", f)
	}
	step(15*time.Second, obs(names, 0x600, syncRow(0x500)))
	step(16*time.Second, obs(names, 0x700, syncRow(0x600)))
	if f := readState(t, path); f.Mode != "sync" || f.LSN != "0/600" || f.Since != "2026-12-12T10:00:16Z" {
		t.Fatalf("sync: %+v", f)
	}
	if strings.Join(db.actions, ",") != "degrade,restore symbolon_standby" {
		t.Fatalf("actions %v", db.actions)
	}
	for _, msg := range []string{"replication guard started", "replication degraded", "replication restoring",
		"replication synchronous"} {
		if !strings.Contains(logs.String(), `"msg":"`+msg+`"`) {
			t.Errorf("no %q in %s", msg, logs)
		}
	}
	if !strings.Contains(logs.String(), `"level":"WARN","msg":"replication degraded"`) {
		t.Errorf("degraded is not a warning: %s", logs)
	}
}

// TestGuardObserveError: an error changes neither mode nor timers nor the setting, and is logged unless the guard
// is stopping.
func TestGuardObserveError(t *testing.T) {
	db := &fakeDB{}
	g, c, logs, path := newGuard(t, db)
	ctx := context.Background()
	db.obsErr = errors.New("connection refused")
	g.Tick(ctx)
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) || g.started {
		t.Fatalf("an error started the guard: %v", err)
	}
	if !strings.Contains(logs.String(), "cannot observe the primary") {
		t.Fatalf("log %s", logs)
	}
	db.obsErr = nil
	db.obs = []Observation{obs(names, 1, nil), obs(names, 1, nil)}
	g.Tick(ctx) // start
	if g.state.Mode != ModeSync || !g.state.Unhealthy.IsZero() {
		t.Fatalf("start with a fresh timer: %+v", g.state)
	}
	c.t = at(time.Second)
	g.Tick(ctx) // unhealthy from 1 s
	before := g.state
	db.obsErr = errors.New("timeout")
	c.t = at(20 * time.Second)
	g.Tick(ctx)
	if g.state != before || len(db.actions) != 0 {
		t.Fatalf("an error changed the state: %+v %v", g.state, db.actions)
	}
	// the timer kept running: the next unhealthy observation degrades
	db.obsErr = nil
	db.obs = []Observation{obs(names, 2, nil)}
	g.Tick(ctx)
	if g.state.Mode != ModeDegraded {
		t.Fatalf("%+v", g.state)
	}
	// cancelled: nothing logged
	logs.Reset()
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	db.obsErr = context.Canceled
	g.Tick(cctx)
	if logs.Len() != 0 {
		t.Fatalf("logged while stopping: %s", logs)
	}
}

// TestGuardActionFails: a failed switch keeps the previous state; the next tick tries again.
func TestGuardActionFails(t *testing.T) {
	db := &fakeDB{degradeErr: errors.New("permission denied")}
	g, c, logs, path := newGuard(t, db)
	ctx := context.Background()
	db.obs = []Observation{obs(names, 1, nil), obs(names, 1, nil), obs(names, 1, nil), obs(names, 2, nil)}
	g.Tick(ctx)
	g.Tick(ctx)
	c.t = at(7 * time.Second)
	g.Tick(ctx)
	if g.state.Mode != ModeSync || !strings.Contains(logs.String(), "cannot switch to asynchronous") {
		t.Fatalf("%+v %s", g.state, logs)
	}
	if readState(t, path).Mode != "sync" {
		t.Fatal("state file changed")
	}
	db.degradeErr = nil
	c.t = at(8 * time.Second)
	g.Tick(ctx)
	if g.state.Mode != ModeDegraded || len(db.actions) != 2 {
		t.Fatalf("retry: %+v %v", g.state, db.actions)
	}

	db = &fakeDB{restoreErr: errors.New("permission denied")}
	g, c, logs, _ = newGuard(t, db)
	row := asyncRow(5)
	db.obs = []Observation{obs("", 5, row), obs("", 5, row), obs("", 5, row), obs("", 5, row)}
	g.Tick(ctx)
	g.Tick(ctx)
	c.t = at(5 * time.Second)
	g.Tick(ctx)
	if g.state.Mode != ModeDegraded || !strings.Contains(logs.String(), "cannot switch to synchronous") {
		t.Fatalf("%+v %s", g.state, logs)
	}
	db.restoreErr = nil
	g.Tick(ctx)
	if g.state.Mode != ModeRestoring {
		t.Fatalf("retry: %+v", g.state)
	}
}

// TestGuardAdopts: an outside change of the setting is logged as a warning and adopted.
func TestGuardAdopts(t *testing.T) {
	db := &fakeDB{obs: []Observation{obs("", 1, nil), obs(names, 1, nil)}}
	g, c, logs, _ := newGuard(t, db)
	g.Tick(context.Background())
	c.t = at(time.Second)
	g.Tick(context.Background())
	if g.state.Mode != ModeSync || !strings.Contains(logs.String(), "changed outside the replication guard") {
		t.Fatalf("%+v %s", g.state, logs)
	}
}

// TestGuardRecord: the state file is rewritten on a change at once, otherwise every 5 s; write errors are logged.
func TestGuardRecord(t *testing.T) {
	db := &fakeDB{}
	g, c, logs, path := newGuard(t, db)
	ctx := context.Background()
	tick := func(d time.Duration) {
		c.t = at(d)
		db.obs = append(db.obs, obs(names, 1, syncRow(1)))
		g.Tick(ctx)
	}
	tick(0)
	tick(5*time.Second - 1)
	if readState(t, path).Updated != "2026-12-12T10:00:00Z" {
		t.Fatal("rewritten before 5 s")
	}
	tick(5 * time.Second)
	if readState(t, path).Updated != "2026-12-12T10:00:05Z" {
		t.Fatal("not rewritten after 5 s")
	}
	// a write error is logged and retried on the next tick
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatal(err)
	}
	tick(11 * time.Second)
	if !strings.Contains(logs.String(), "cannot write its state file") {
		t.Fatalf("log %s", logs)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	tick(11*time.Second + 1)
	if readState(t, path).Updated != "2026-12-12T10:00:11Z" {
		t.Fatal("not retried")
	}
	// no state file configured: nothing written, nothing logged
	g.StatePath = ""
	logs.Reset()
	tick(time.Minute)
	if logs.Len() != 0 {
		t.Fatalf("log %s", logs)
	}
}

// TestGuardRun: one tick per value, stops with the context; the real clock by default.
func TestGuardRun(t *testing.T) {
	db := &fakeDB{obs: []Observation{obs(names, 1, nil), obs(names, 1, nil)}}
	g, _, _, path := newGuard(t, db)
	g.Now = nil
	ctx, cancel := context.WithCancel(context.Background())
	ticks := make(chan time.Time)
	done := make(chan struct{})
	go func() { g.Run(ctx, ticks); close(done) }()
	ticks <- time.Now()
	ticks <- time.Now() // received only after the first tick was handled
	cancel()
	<-done
	f := readState(t, path)
	if updated, err := time.Parse(time.RFC3339, f.Updated); err != nil || time.Since(updated) > time.Minute {
		t.Fatalf("%+v %v", f, err)
	}
}
