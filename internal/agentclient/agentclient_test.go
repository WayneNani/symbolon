package agentclient_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/agent"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/internal/agentclient"
	"github.com/WayneNani/symbolon/testing/harness/agentworld"
)

func params() agent.Params {
	return agent.Params{Handle: "forgejo", Hosts: []string{"api.example.org"}, Mode: agent.ModeProxy, Window: 300, Purpose: "tag"}
}

// scene: an agent registered for one secret; sleep runs onSleep (the human) and advances the clock.
type scene struct {
	w       *agentworld.World
	a       *agentworld.Agent
	asker   *agentclient.Asker
	onSleep func()
	sleeps  int
}

func newScene(t *testing.T) *scene {
	w := agentworld.New(t)
	a := w.NewAgent()
	sec := w.Secret("forgejo token", "tok-1-not-a-secret-x")
	a.Register("claude-ci", items.AgentSecret{Handle: "forgejo", Item: items.ID(sec), Hosts: []string{"api.example.org"}})
	s := &scene{w: w, a: a}
	now := func() time.Time { return time.Unix(int64(w.Clock), 0) }
	s.asker = agentclient.New(a.Machine, now, func(context.Context, time.Duration) error {
		s.sleeps++
		w.Clock += 2
		if s.onSleep != nil {
			s.onSleep()
		}
		return nil
	}, 0)
	return s
}

func TestAskApproved(t *testing.T) { // AG-7, AG-12
	s := newScene(t)
	s.onSleep = func() { s.w.DecideAll(true) }
	r, d, err := s.asker.Ask(s.w.Ctx, s.a.Session(), params(), time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}
	if string(d.Value) != "tok-1-not-a-secret-x" || d.Window != items.DefaultAgentWindow || r.Agent != s.a.ID() ||
		r.Account != s.w.Account() || s.sleeps != 1 {
		t.Fatalf("decision: %d %d", d.Window, s.sleeps)
	}
}

// TestAskHint (AG-28, AG-29): the first request has no hint; every decision, a denial as well, brings the key for the
// next one, also for another process of the same machine; a machine that cannot keep it still gets its decisions.
func TestAskHint(t *testing.T) {
	s := newScene(t)
	var slots [][]byte
	s.onSleep = func() {
		slots = append(slots, s.w.Srv.AgentSlot(s.w.Account()))
		s.w.DecideAll(len(slots) == 2)
	}
	ask := func(want error) {
		t.Helper()
		if _, _, err := s.asker.Ask(s.w.Ctx, s.a.Session(), params(), time.Minute, nil); !errors.Is(err, want) {
			t.Fatalf("ask: %v", err)
		}
	}
	ask(agent.ErrDenied)
	counter := s.a.Machine.State().Counter
	ask(nil)
	if slots[0] != nil || len(slots[1]) != agent.HintSlot {
		t.Fatalf("slots of %d and %d bytes", len(slots[0]), len(slots[1]))
	}
	if s.a.Machine.State().Counter != counter {
		t.Fatal("an unchanged key was written again")
	}
	tab, err := s.w.Eng.AgentHints(s.w.Ctx, s.w.Device, []logs.ID{s.w.Vault})
	if err != nil {
		t.Fatal(err)
	}
	name, r, err := agent.OpenHint(tab.Encode(), slots[1], s.w.Clock)
	if err != nil || name != "claude-ci" || r.Handle != "forgejo" || r.Destination() != "api.example.org" {
		t.Fatalf("%q %v", name, err)
	}
}

func TestAskDenied(t *testing.T) {
	s := newScene(t)
	s.onSleep = func() { s.w.DecideAll(false) }
	_, d, err := s.asker.Ask(s.w.Ctx, s.a.Session(), params(), time.Minute, nil)
	if !errors.Is(err, agent.ErrDenied) || d == nil {
		t.Fatalf("denied: %v", err)
	}
}

func TestAskTimeout(t *testing.T) {
	s := newScene(t)
	_, _, err := s.asker.Ask(s.w.Ctx, s.a.Session(), params(), 5*time.Second, nil)
	if !errors.Is(err, agentclient.ErrTimeout) || s.sleeps != 3 {
		t.Fatalf("timeout: %v after %d polls", err, s.sleeps)
	}
	// The wait is capped at the server's lifetime of a request.
	s2 := newScene(t)
	_, _, err = s2.asker.Ask(s2.w.Ctx, s2.a.Session(), params(), time.Hour, nil)
	if !errors.Is(err, agentclient.ErrTimeout) || s2.sleeps != int(agentclient.MaxTimeout/(2*time.Second)) {
		t.Fatalf("capped timeout: %v after %d polls", err, s2.sleeps)
	}
}

// forging is a machine session whose decision envelope is replaced (the server forges one).
type forging struct {
	agentclient.Transport
	env []byte
}

func (f forging) GetAgentDecision(context.Context, logs.ID) (bool, []byte, error) {
	return true, f.env, nil
}

// failing fails one call.
type failing struct {
	agentclient.Transport
	create, get error
}

func (f failing) CreateAgentRequest(ctx context.Context, id logs.ID, env, hint []byte) error {
	if f.create != nil {
		return f.create
	}
	return f.Transport.CreateAgentRequest(ctx, id, env, hint)
}

func (f failing) GetAgentDecision(ctx context.Context, id logs.ID) (bool, []byte, error) {
	if f.get != nil {
		return false, nil, f.get
	}
	return f.Transport.GetAgentDecision(ctx, id)
}

// down fails the account-log fetch.
type down struct{ agentclient.Transport }

func (down) GetLog(context.Context, logs.LogID, uint64) ([][]byte, error) {
	return nil, machine.ErrUnreachable
}

func TestAskFailures(t *testing.T) {
	s := newScene(t)
	boom := errors.New("boom")
	if _, _, err := s.asker.Ask(s.w.Ctx, forging{Transport: s.a.Session(), env: []byte("garbage")}, params(),
		time.Minute, nil); err == nil {
		t.Fatal("garbage decision accepted")
	}
	if _, _, err := s.asker.Ask(s.w.Ctx, failing{Transport: s.a.Session(), create: boom}, params(), time.Minute, nil); !errors.Is(err, boom) {
		t.Fatalf("create: %v", err)
	}
	if _, _, err := s.asker.Ask(s.w.Ctx, failing{Transport: s.a.Session(), get: boom}, params(), time.Minute, nil); !errors.Is(err, boom) {
		t.Fatalf("get: %v", err)
	}
	if _, _, err := s.asker.Ask(s.w.Ctx, down{s.a.Session()}, params(), time.Minute, nil); !errors.Is(err, machine.ErrUnreachable) {
		t.Fatalf("down: %v", err)
	}
	p := params()
	p.Handle = "Bad"
	if _, _, err := s.asker.Ask(s.w.Ctx, s.a.Session(), p, time.Minute, nil); !errors.Is(err, agent.ErrInvalid) {
		t.Fatalf("params: %v", err)
	}
	// The owner log is synced again before the decision is opened; a failure there is returned.
	flaky := &flakyLog{Transport: s.a.Session()}
	s.onSleep = func() { s.w.DecideAll(true); flaky.fail = true }
	if _, _, err := s.asker.Ask(s.w.Ctx, flaky, params(), time.Minute, nil); !errors.Is(err, machine.ErrUnreachable) {
		t.Fatalf("second owner sync: %v", err)
	}
	// An interrupted wait ends the ask.
	s.onSleep = nil
	stop := agentclient.New(s.a.Machine, nil, func(context.Context, time.Duration) error { return context.Canceled }, 0)
	if _, _, err := stop.Ask(s.w.Ctx, s.a.Session(), params(), time.Minute, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("interrupted: %v", err)
	}
}

// flakyLog fails the account-log fetch once fail is set.
type flakyLog struct {
	agentclient.Transport
	fail bool
}

func (f *flakyLog) GetLog(ctx context.Context, id logs.LogID, from uint64) ([][]byte, error) {
	if f.fail {
		return nil, machine.ErrUnreachable
	}
	return f.Transport.GetLog(ctx, id, from)
}

func TestDefaultWait(t *testing.T) {
	w := agentworld.New(t)
	a := w.NewAgent()
	asker := agentclient.New(a.Machine, nil, nil, time.Millisecond)
	ctx, cancel := context.WithCancel(w.Ctx)
	cancel()
	// The request is refused by no device (no record); the wait ends with the context.
	if _, _, err := asker.Ask(ctx, a.Session(), params(), time.Minute, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled wait: %v", err)
	}
	ctx2, cancel2 := context.WithTimeout(w.Ctx, time.Second)
	defer cancel2()
	if _, _, err := asker.Ask(ctx2, a.Session(), params(), 5*time.Millisecond, nil); !errors.Is(err, agentclient.ErrTimeout) {
		t.Fatalf("real timer: %v", err)
	}
}

func TestAskWithCreated(t *testing.T) { // AG-27: the code is known once the request is stored, before the wait
	s := newScene(t)
	var seen []*agent.Request
	var sleepsAtCall int
	created := func(r *agent.Request) {
		seen = append(seen, r)
		sleepsAtCall = s.sleeps
	}
	s.onSleep = func() { s.w.DecideAll(true) }
	r, _, err := s.asker.Ask(s.w.Ctx, s.a.Session(), params(), time.Minute, created)
	if err != nil {
		t.Fatal(err)
	}
	if len(seen) != 1 || seen[0] != r || sleepsAtCall != 0 {
		t.Fatalf("created called %d times, after %d polls", len(seen), sleepsAtCall)
	}
	// A request the server did not store is never announced.
	boom := errors.New("boom")
	if _, _, err := s.asker.Ask(s.w.Ctx, failing{Transport: s.a.Session(), create: boom}, params(), time.Minute,
		created); !errors.Is(err, boom) || len(seen) != 1 {
		t.Fatalf("create failed: %v, %d calls", err, len(seen))
	}
}

func TestConfirm(t *testing.T) { // PX-21
	s := newScene(t)
	approver := s.w.Device.Authority()
	if err := s.asker.Confirm(s.w.Ctx, s.a.Session(), approver); err != nil {
		t.Fatal(err)
	}
	if err := s.asker.Confirm(s.w.Ctx, s.a.Session(), logs.ID{9}); !errors.Is(err, agent.ErrApprover) {
		t.Fatalf("unknown device: %v", err)
	}
	flaky := &flakyLog{Transport: s.a.Session(), fail: true}
	if err := s.asker.Confirm(s.w.Ctx, flaky, approver); !errors.Is(err, machine.ErrUnreachable) {
		t.Fatalf("no answer: %v", err)
	}
	s.w.Srv.RevokeAgent(s.a.ID())
	if err := s.asker.Confirm(s.w.Ctx, s.a.Session(), approver); err == nil || errors.Is(err, machine.ErrUnreachable) {
		t.Fatalf("revoked agent: %v", err)
	}
}
