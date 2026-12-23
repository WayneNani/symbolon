package machine_test

import (
	"context"
	"errors"
	stdsync "sync"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
)

// TestTwoProcesses (07 CS-4a): two processes on one machine directory. Each works on the state as it is stored, so
// neither takes back what the other wrote.
func TestTwoProcesses(t *testing.T) {
	w := newWorld(t)
	st := newStore()
	first := w.initMachine(st)
	second, err := machine.Open(st, platform, w.now)
	ok(t, err)
	w.approve(first, "prod")
	w.write(logs.NewID(), apiKey("a", "1"))
	r, err := second.Secrets(w.ctx, w.session(second), "prod") // sees the grant the first one accepted
	ok(t, err)
	if len(r.Entry.Secrets) != 1 {
		t.Fatalf("%d secrets", len(r.Entry.Secrets))
	}
	ok(t, first.SetTTL(60))
	fresh, err := machine.Open(st, platform, w.now)
	ok(t, err)
	got := fresh.State()
	if len(got.Grants) != 1 || len(got.Heads) != 1 || got.TTL != 60 {
		t.Fatalf("state after both wrote: %d grants, %d heads, TTL %d", len(got.Grants), len(got.Heads), got.TTL)
	}
}

// TestParallelReads: many reads at once on one directory all succeed.
func TestParallelReads(t *testing.T) {
	w := newWorld(t)
	st := sync.FileStore{Dir: t.TempDir()}
	w.approve(w.initMachine(st), "prod")
	w.write(logs.NewID(), apiKey("a", "1"))
	var wg stdsync.WaitGroup
	for range 8 {
		wg.Go(func() {
			m, err := machine.Open(st, platform, w.now)
			if err == nil {
				_, err = m.Secrets(w.ctx, w.session(m), "prod")
			}
			if err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
}

// noLocks is a store whose directory takes no lock file.
type noLocks struct{ *store }

func (noLocks) TryLock(string) (func(), error) { return nil, errDisk }

// TestLocked: what an operation does when it does not get the lock, and when the stored state is an older one.
func TestLocked(t *testing.T) {
	machine.SetLockWait(t, 0)
	w := newWorld(t)
	st := newStore()
	m := w.initMachine(st)
	old, err := st.Load("machine-state")
	ok(t, err)
	w.approve(m, "prod")
	w.write(logs.NewID(), apiKey("a", "1"))
	_, err = m.Secrets(w.ctx, w.session(m), "prod")
	ok(t, err)

	machine.SetLockWait(t, time.Minute)
	release, err := st.TryLock("session")
	ok(t, err)
	ctx, cancel := context.WithCancel(w.ctx)
	cancel()
	_, err = m.Secrets(ctx, w.session(m), "prod")
	want(t, err, context.Canceled)
	release()
	machine.SetLockWait(t, 0)
	_, _ = m.Secrets(ctx, w.session(m), "prod") // a request that is over gives the lock back as well
	_, err = m.Secrets(w.ctx, w.session(m), "prod")
	ok(t, err)

	ro, err := machine.Open(noLocks{st}, platform, w.now) // a read-only directory
	ok(t, err)
	r, err := ro.Secrets(w.ctx, down{}, "prod")
	ok(t, err)
	if !r.Offline {
		t.Error("not from the cache")
	}
	want(t, ro.SetTTL(60), errDisk)

	ok(t, st.Save("machine-state", old))
	want(t, m.SetTTL(60), sync.ErrStateChanged)
	st.failLoad["machine-state"] = errDisk
	want(t, m.SetTTL(60), errDisk)
}

// TestLockTimeout: a lock that stays held ends the operation with an error of its own.
func TestLockTimeout(t *testing.T) {
	w := newWorld(t)
	st := newStore()
	m := w.initMachine(st)
	machine.SetLockWait(t, 0)
	release, err := st.TryLock("session")
	ok(t, err)
	defer release()
	want(t, m.SetTTL(60), sync.ErrLocked)
}

// TestLogMarksAfterLostEngineState (07 CS-23): the engine state is lost, the machine state is not. A server that
// serves the owner's log or the vault log shorter than at the last fetch, or another one, is refused.
func TestLogMarksAfterLostEngineState(t *testing.T) {
	w := newWorld(t)
	st := newStore()
	m := w.initMachine(st)
	w.approve(m, "prod")
	w.write(logs.NewID(), apiKey("a", "1"))
	_, err := m.Secrets(w.ctx, w.session(m), "prod")
	ok(t, err)
	cut := func(kind logs.Kind) sync.Transport {
		s := w.session(m)
		return hook{Transport: s, getLog: func(id logs.LogID, from uint64) ([][]byte, error) {
			es, err := s.GetLog(w.ctx, id, from)
			if id.Kind == kind && len(es) > 0 {
				es = es[:len(es)-1]
			}
			return es, err
		}}
	}
	st.forgot["state"] = true
	_, err = m.Secrets(w.ctx, cut(logs.KindVault), "prod")
	want(t, err, sync.ErrRollback)
	// The owner's log: another entry, a fetch, and the server takes the entry back.
	_, out, err := w.admin.AddRecoveryCodes()
	ok(t, err)
	ok(t, w.e.Publish(w.ctx, out))
	_, err = m.Secrets(w.ctx, w.session(m), "prod")
	ok(t, err)
	st.forgot["state"] = true
	_, err = m.Secrets(w.ctx, cut(logs.KindAccount), "prod")
	want(t, err, sync.ErrRollback)
	st.forgot["state"] = true
	_, err = m.Secrets(w.ctx, w.session(m), "prod")
	ok(t, err)
}

// TestInitOverLeftState: an Init that ended between its files does not stop the next one; a state that cannot be
// read does.
func TestInitOverLeftState(t *testing.T) {
	w := newWorld(t)
	st := newStore()
	ok(t, st.Save("machine-state", []byte("left")))
	w.initMachine(st)
	st = newStore()
	st.failLoad["machine-state"] = errDisk
	if _, err := machine.Init(w.ctx, w.params(st)); !errors.Is(err, errDisk) {
		t.Fatalf("got %v", err)
	}
}
