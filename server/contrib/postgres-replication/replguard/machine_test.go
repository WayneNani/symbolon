package replguard

import (
	"testing"
	"time"
)

var (
	t0     = time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	params = Params{Timeout: 7 * time.Second, CatchUp: DefaultCatchUp, MaxLag: DefaultMaxLag}
)

const names = `FIRST 1 ("symbolon_standby")`

func at(d time.Duration) time.Time { return t0.Add(d) }

// obs builds an observation; a nil standby means no row.
func obs(n string, current LSN, sb *Standby) Observation {
	return Observation{Names: n, Current: current, Standby: sb}
}

func syncRow(flush LSN) *Standby {
	return &Standby{State: "streaming", SyncState: "sync", Flush: flush}
}
func asyncRow(flush LSN) *Standby {
	return &Standby{State: "streaming", SyncState: "async", Flush: flush}
}

func TestStart(t *testing.T) {
	s := Start(obs(names, 100, nil), t0)
	if s != (State{Mode: ModeSync, Since: t0, LSN: 100}) {
		t.Fatalf("non-empty setting: %+v", s)
	}
	s = Start(obs("", 200, nil), t0)
	if s != (State{Mode: ModeDegraded, Since: t0, LSN: 200}) {
		t.Fatalf("empty setting: %+v", s)
	}
}

func TestHealthy(t *testing.T) {
	cases := []struct {
		name string
		sb   *Standby
		want bool
	}{
		{"no row", nil, false},
		{"catchup", &Standby{State: "catchup", SyncState: "sync", Flush: 1}, false},
		{"async", asyncRow(1), false},
		{"potential", &Standby{State: "streaming", SyncState: "potential", Flush: 1}, false},
		{"unknown state", &Standby{State: "unknown", SyncState: "sync", Flush: 1}, false},
		{"unknown sync state", &Standby{State: "streaming", SyncState: "unknown", Flush: 1}, false},
		{"sync", syncRow(1), true},
	}
	for _, c := range cases {
		if got := healthy(obs(names, 1, c.sb)); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestCaughtUp(t *testing.T) {
	const cur = LSN(100 << 20)
	cases := []struct {
		name string
		sb   *Standby
		want bool
	}{
		{"no row", nil, false},
		{"catchup", &Standby{State: "catchup", Flush: cur}, false},
		{"no flush position", &Standby{State: "streaming"}, false},
		{"unknown state", &Standby{State: "unknown", Flush: cur}, false},
		{"exactly 16 MiB", asyncRow(cur - 16<<20), true},
		{"16 MiB and one byte", asyncRow(cur - 16<<20 - 1), false},
		{"level", asyncRow(cur), true},
		{"ahead", asyncRow(cur + 1), true},
	}
	for _, c := range cases {
		if got := params.caughtUp(obs("", cur, c.sb)); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
	// a fresh cluster's WAL position is below 16 MiB: no flush position is still not caught up
	if params.caughtUp(obs("", 1<<20, &Standby{State: "streaming"})) {
		t.Error("no flush position on a young cluster")
	}
}

// TestSyncDegradesAfterTimeout: the timer starts at the first unhealthy observation and degrades at exactly 7 s.
func TestSyncDegradesAfterTimeout(t *testing.T) {
	s := Start(obs(names, 10, syncRow(10)), t0)
	s, a := params.Step(s, obs(names, 11, nil), at(time.Second))
	if a != ActionNone || s.Unhealthy != at(time.Second) {
		t.Fatalf("first unhealthy: %v %+v", a, s)
	}
	s, a = params.Step(s, obs(names, 12, asyncRow(5)), at(8*time.Second-time.Nanosecond))
	if a != ActionNone || s.Mode != ModeSync || s.Unhealthy != at(time.Second) {
		t.Fatalf("just below the timeout: %v %+v", a, s)
	}
	s, a = params.Step(s, obs(names, 13, nil), at(8*time.Second))
	want := State{Mode: ModeDegraded, Since: at(8 * time.Second), LSN: 13, Acted: at(8 * time.Second)}
	if a != ActionDegrade || s != want {
		t.Fatalf("at the timeout: %v %+v", a, s)
	}
}

// TestHealthyResetsTimer: one healthy observation restarts the unhealthy timer.
func TestHealthyResetsTimer(t *testing.T) {
	s := Start(obs(names, 10, nil), t0)
	s, _ = params.Step(s, obs(names, 10, nil), at(0))
	s, a := params.Step(s, obs(names, 10, syncRow(10)), at(6*time.Second))
	if a != ActionNone || !s.Unhealthy.IsZero() {
		t.Fatalf("healthy: %v %+v", a, s)
	}
	s, a = params.Step(s, obs(names, 10, nil), at(7*time.Second))
	if a != ActionNone || s.Unhealthy != at(7*time.Second) {
		t.Fatalf("unhealthy again: %v %+v", a, s)
	}
	if _, a = params.Step(s, obs(names, 10, nil), at(14*time.Second-1)); a != ActionNone {
		t.Fatalf("timer was not reset: %v", a)
	}
	if _, a = params.Step(s, obs(names, 10, nil), at(14*time.Second)); a != ActionDegrade {
		t.Fatalf("no degrade: %v", a)
	}
}

func degradedAt(lsn LSN) State { return State{Mode: ModeDegraded, Since: t0, LSN: lsn, Acted: t0} }

// TestDegradedRestoresAfterCatchUp: caught up for exactly 5 s restores; a lagging observation restarts the timer.
func TestDegradedRestoresAfterCatchUp(t *testing.T) {
	const cur = LSN(1 << 30)
	s := degradedAt(cur)
	s, a := params.Step(s, obs("", cur, asyncRow(cur-1)), at(10*time.Second))
	if a != ActionNone || s.CaughtUp != at(10*time.Second) {
		t.Fatalf("first caught up: %v %+v", a, s)
	}
	s, a = params.Step(s, obs("", cur, asyncRow(cur-DefaultMaxLag-1)), at(12*time.Second))
	if a != ActionNone || !s.CaughtUp.IsZero() {
		t.Fatalf("lagging: %v %+v", a, s)
	}
	s, _ = params.Step(s, obs("", cur, asyncRow(cur-DefaultMaxLag)), at(13*time.Second))
	s, a = params.Step(s, obs("", cur, asyncRow(cur)), at(18*time.Second-1))
	if a != ActionNone || s.Mode != ModeDegraded {
		t.Fatalf("just below 5 s: %v %+v", a, s)
	}
	s, a = params.Step(s, obs("", cur+5, asyncRow(cur)), at(18*time.Second))
	want := State{Mode: ModeRestoring, Since: at(18 * time.Second), LSN: cur + 5, Unhealthy: at(18 * time.Second),
		Acted: at(18 * time.Second)}
	if a != ActionRestore || s != want {
		t.Fatalf("after 5 s: %v %+v", a, s)
	}
	// an observation long after the last one: restores at once
	s = degradedAt(cur)
	s, _ = params.Step(s, obs("", cur, asyncRow(cur)), at(10*time.Second))
	if _, a = params.Step(s, obs("", cur, asyncRow(cur)), at(time.Minute)); a != ActionRestore {
		t.Fatalf("late observation: %v", a)
	}
}

// TestDegradedStaysWithoutStandby: no row or a standby that is not streaming never restores.
func TestDegradedStaysWithoutStandby(t *testing.T) {
	s := degradedAt(5)
	for i, sb := range []*Standby{nil, {State: "catchup", Flush: 5}} {
		var a Action
		s, a = params.Step(s, obs("", 5, sb), at(time.Duration(i+10)*time.Minute))
		if a != ActionNone || !s.CaughtUp.IsZero() || s.Mode != ModeDegraded {
			t.Fatalf("%d: %v %+v", i, a, s)
		}
	}
}

func restoringAt(lsn LSN) State {
	return State{Mode: ModeRestoring, Since: t0, LSN: lsn, Unhealthy: t0, Acted: t0}
}

// TestRestoringBecomesSync: the first synchronous observation raises the target to its WAL position; a later one
// whose flush reaches the target makes the mode sync.
func TestRestoringBecomesSync(t *testing.T) {
	s := restoringAt(100)
	s, a := params.Step(s, obs(names, 150, syncRow(120)), at(time.Second))
	if a != ActionNone || !s.Confirmed || s.LSN != 150 || !s.Unhealthy.IsZero() || s.Mode != ModeRestoring {
		t.Fatalf("first sync: %v %+v", a, s)
	}
	s, a = params.Step(s, obs(names, 160, syncRow(149)), at(2*time.Second))
	if a != ActionNone || s.Mode != ModeRestoring || s.LSN != 150 {
		t.Fatalf("below the target: %v %+v", a, s)
	}
	confirmed := s
	s, a = params.Step(confirmed, obs(names, 170, syncRow(150)), at(3*time.Second))
	want := State{Mode: ModeSync, Since: at(3 * time.Second), LSN: 150, Acted: t0}
	if a != ActionSynced || s != want {
		t.Fatalf("target reached: %v %+v", a, s)
	}
	if s, a = params.Step(confirmed, obs(names, 170, syncRow(151)), at(3*time.Second)); a != ActionSynced || s != want {
		t.Fatalf("target passed: %v %+v", a, s)
	}
}

// TestRestoringKeepsHigherTarget: the target is never lowered by the confirming observation.
func TestRestoringKeepsHigherTarget(t *testing.T) {
	s, _ := params.Step(restoringAt(300), obs(names, 200, syncRow(200)), at(time.Second))
	if s.LSN != 300 || !s.Confirmed {
		t.Fatalf("%+v", s)
	}
	s, _ = params.Step(restoringAt(300), obs(names, 300, syncRow(300)), at(time.Second))
	if s.LSN != 300 || !s.Confirmed {
		t.Fatalf("equal: %+v", s)
	}
}

// TestRestoringDegradesAfterTimeout: not confirmed within the timeout of the restore → degraded again.
func TestRestoringDegradesAfterTimeout(t *testing.T) {
	s, a := params.Step(restoringAt(100), obs(names, 100, asyncRow(100)), at(7*time.Second-1))
	if a != ActionNone || s.Mode != ModeRestoring {
		t.Fatalf("below the timeout: %v %+v", a, s)
	}
	s, a = params.Step(s, obs(names, 110, nil), at(7*time.Second))
	want := State{Mode: ModeDegraded, Since: at(7 * time.Second), LSN: 110, Acted: at(7 * time.Second)}
	if a != ActionDegrade || s != want {
		t.Fatalf("at the timeout: %v %+v", a, s)
	}
	// once confirmed, a lost standby starts a new timer
	s, _ = params.Step(restoringAt(100), obs(names, 100, syncRow(90)), at(20*time.Second))
	s, a = params.Step(s, obs(names, 100, nil), at(21*time.Second))
	if a != ActionNone || s.Unhealthy != at(21*time.Second) || !s.Confirmed {
		t.Fatalf("lost after confirmation: %v %+v", a, s)
	}
}

// TestDrift: a setting that contradicts the mode is adopted as at start-up, but only once the guard's own last
// change had the timeout to become visible.
func TestDrift(t *testing.T) {
	// degraded, but someone set a standby: sync with a fresh timer
	s, a := params.Step(degradedAt(5), obs(names, 9, nil), at(7*time.Second))
	if a != ActionAdopted || s != (State{Mode: ModeSync, Since: at(7 * time.Second), LSN: 9}) {
		t.Fatalf("degraded with a standby set: %v %+v", a, s)
	}
	// within the grace of the guard's own change: no drift
	s, a = params.Step(degradedAt(5), obs(names, 9, nil), at(7*time.Second-1))
	if a != ActionNone || s.Mode != ModeDegraded {
		t.Fatalf("within the grace: %v %+v", a, s)
	}
	// sync, but someone emptied the setting
	s, a = params.Step(Start(obs(names, 1, nil), t0), obs("", 9, syncRow(9)), at(time.Second))
	if a != ActionAdopted || s.Mode != ModeDegraded || s.LSN != 9 {
		t.Fatalf("sync with an empty setting: %v %+v", a, s)
	}
	// restoring, the setting emptied after the grace
	s, a = params.Step(restoringAt(1), obs("", 9, nil), at(7*time.Second))
	if a != ActionAdopted || s.Mode != ModeDegraded {
		t.Fatalf("restoring with an empty setting: %v %+v", a, s)
	}
	// restoring with the setting still empty within the grace: the timer runs as usual
	s, a = params.Step(restoringAt(1), obs("", 9, nil), at(time.Second))
	if a != ActionNone || s.Mode != ModeRestoring {
		t.Fatalf("restoring within the grace: %v %+v", a, s)
	}
}
