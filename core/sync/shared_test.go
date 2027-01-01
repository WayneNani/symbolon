package sync_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// TestTwoProcesses (07 CS-4a, OI-324): two processes of one device on one state. The one that started first and
// writes last is refused instead of taking the other's mark back; after it opened the state again it goes on.
func TestTwoProcesses(t *testing.T) {
	f := newFam(t)
	a, b := f.a, f.join(t, "bob")
	v := a.sharedVault(t)
	first, err := a.open(func(*sync.Config) {}) // process 1 starts
	ok(t, err)
	ok(t, first.CheckStored())
	a.reopen() // process 2 starts, shares the vault and ends
	a.mustRead(t, v, 1)
	a.grant(t, v, logs.RoleRead, b)
	stored, err := a.store.Load(sync.StateFile)
	ok(t, err)
	want(t, first.CheckStored(), sync.ErrStateChanged)
	_, err = first.PublishGossip(f.w.ctx, a.d.AK(), a.d.AKEpoch()) // process 1 writes any state
	want(t, err, sync.ErrStateChanged)
	now, err := a.store.Load(sync.StateFile)
	ok(t, err)
	if string(now) != string(stored) {
		t.Error("the stored state was replaced")
	}
	first, err = a.open(func(*sync.Config) {})
	ok(t, err)
	_, err = first.PublishGossip(f.w.ctx, a.d.AK(), a.d.AKEpoch())
	ok(t, err)
	ok(t, first.CheckStored())
}

// TestCheckStored: a sync of another process that found nothing new changes only the write counter; the engine goes on
// from it. Anything else is a change.
func TestCheckStored(t *testing.T) {
	x := newWorld(t).create("alice")
	other, err := x.open(func(*sync.Config) {})
	ok(t, err)
	ok(t, other.Persist())
	ok(t, x.e.CheckStored())
	if got, w := x.e.State().Counter, other.State().Counter; got != w {
		t.Errorf("counter %d, stored %d", got, w)
	}
	ok(t, x.e.Persist()) // on top of the other's
	want(t, other.Persist(), sync.ErrStateChanged)
	ok(t, x.store.Save(sync.StateFile, []byte("x")))
	want(t, x.e.CheckStored(), sync.ErrState)
	x.store = sync.NewMemStore()
	x.reopen()
	ok(t, x.e.CheckStored()) // nothing stored yet, nothing seen
	ok(t, x.e.Persist())
	gone := failingStore{Store: x.store}
	e, err := x.open(func(c *sync.Config) { c.Store = &gone })
	ok(t, err)
	gone.load = sync.ErrNotFound
	want(t, e.CheckStored(), sync.ErrStateChanged)
	gone.load = errBoom
	want(t, e.CheckStored(), errBoom)
}

// TestStoredState (07 CS-23): what Open does with a missing or a leftover state.
func TestStoredState(t *testing.T) {
	x := newWorld(t).create("alice")
	as := func(s sync.StoredState) func(*sync.Config) { return func(c *sync.Config) { c.Stored = s } }
	_, err := x.open(as(sync.StoredRequired))
	ok(t, err)
	fresh, err := x.open(as(sync.StoredNew))
	ok(t, err)
	if fresh.State().Counter != 0 {
		t.Error("a new holder took over the stored state")
	}
	ok(t, fresh.Persist()) // replaces what was left
	again, err := x.open(as(sync.StoredRequired))
	ok(t, err)
	if again.State().Counter != 1 {
		t.Errorf("counter %d", again.State().Counter)
	}
	x.store = sync.NewMemStore()
	_, err = x.open(as(sync.StoredRequired))
	want(t, err, sync.ErrStateMissing)
	_, err = x.open(as(sync.StoredAny))
	ok(t, err)
}

// halfSave is a store whose next save replaces the file and then reports a failure (the directory's sync failed).
type halfSave struct {
	*sync.MemStore
	fail bool
}

func (s *halfSave) Save(name string, b []byte) error {
	err := s.MemStore.Save(name, b)
	if s.fail {
		s.fail = false
		return errBoom
	}
	return err
}

func TestGuarded(t *testing.T) {
	s := &halfSave{MemStore: sync.NewMemStore()}
	g := sync.NewGuarded(s, "x")
	_, err := g.Load()
	want(t, err, sync.ErrNotFound)
	ok(t, g.Check())
	ok(t, g.Save([]byte("1")))
	ok(t, g.Check())

	// A write that failed and did not reach the file changes nothing.
	want(t, sync.NewGuarded(failingStore{Store: s, save: errBoom}, "x").Save([]byte("0")), sync.ErrStateChanged)
	broken := failingStore{Store: s, save: errBoom}
	b := sync.NewGuarded(broken, "x")
	_, err = b.Load()
	ok(t, err)
	want(t, b.Save([]byte("0")), errBoom)
	ok(t, b.Check())
	ok(t, s.MemStore.Save("x", []byte("other")))
	want(t, b.Check(), sync.ErrStateChanged)
	ok(t, s.MemStore.Save("x", []byte("1")))

	// A write that failed after it replaced the file is an own one; the next write goes on from it.
	s.fail = true
	want(t, g.Save([]byte("2")), errBoom)
	ok(t, g.Check())
	ok(t, g.Save([]byte("3")))
	ok(t, s.MemStore.Save("x", []byte("2"))) // no longer: another process put it there
	want(t, g.Check(), sync.ErrStateChanged)

	// Another holder that has not read the file does not replace it; reading it makes it its own.
	other := sync.NewGuarded(s, "x")
	want(t, other.Save([]byte("4")), sync.ErrStateChanged)
	_, err = other.Load()
	ok(t, err)
	ok(t, other.Save([]byte("4")))
	want(t, g.Save([]byte("5")), sync.ErrStateChanged)
	got, err := s.Load("x")
	ok(t, err)
	if string(got) != "4" {
		t.Errorf("stored %q", got)
	}

	// A file that vanished is a change as well.
	gone := sync.NewGuarded(failingStore{Store: s, load: sync.ErrNotFound}, "x")
	ok(t, gone.Check())
	ok(t, gone.Save([]byte("6")))
	want(t, gone.Check(), sync.ErrStateChanged)

	want(t, sync.NewGuarded(failingStore{Store: s, load: errBoom}, "x").Check(), errBoom)
	want(t, sync.NewGuarded(lockless{s}, "x").Save(nil), errBoom)
}

// lockless is a store whose locks fail.
type lockless struct{ sync.Store }

func (lockless) TryLock(string) (func(), error) { return nil, errBoom }

func TestLock(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	for name, s := range map[string]sync.Store{"memory": sync.NewMemStore(), "files": sync.FileStore{Dir: dir}} {
		release, err := sync.Lock(ctx, s, "session", 0)
		ok(t, err)
		_, err = sync.Lock(ctx, s, "session", 0)
		if !errors.Is(err, sync.ErrLocked) {
			t.Fatalf("%s: %v", name, err)
		}
		_, err = sync.Lock(ctx, s, "session", 30*time.Millisecond)
		want(t, err, sync.ErrLocked)
		other, err := sync.Lock(ctx, s, "other", 0) // another name is another lock
		ok(t, err)
		other()
		gone, cancel := context.WithCancel(ctx)
		cancel()
		_, err = sync.Lock(gone, s, "session", time.Hour)
		want(t, err, context.Canceled)
		got := make(chan error)
		go func() {
			again, err := sync.Lock(ctx, s, "session", time.Minute)
			if err == nil {
				again()
			}
			got <- err
		}()
		release()
		ok(t, <-got)
	}
	if _, err := os.Stat(filepath.Join(dir, ".lock-session")); err != nil {
		t.Error(err)
	}
	_, err := (sync.FileStore{Dir: dir}).TryLock("../x")
	want(t, err, sync.ErrInvalid)
	_, err = (sync.FileStore{Dir: filepath.Join(dir, "missing")}).TryLock("x")
	want(t, err, os.ErrNotExist)
	release, err := sync.Lock(ctx, failingStore{}, "x", 0) // no Locker: one process, no lock
	ok(t, err)
	release()
}

// busyStore is a store whose lock another process holds; it counts the attempts to take it.
type busyStore struct {
	sync.Store
	tries int
}

func (b *busyStore) TryLock(string) (func(), error) {
	b.tries++
	return nil, sync.ErrLocked
}

// TestLockWait (07 CS-4a): without a wait the lock is tried once, with a wait of one pause twice.
func TestLockWait(t *testing.T) {
	for wait, tries := range map[time.Duration]int{0: 1, 25 * time.Millisecond: 2} {
		b := &busyStore{Store: sync.NewMemStore()}
		_, err := sync.Lock(context.Background(), b, "x", wait)
		want(t, err, sync.ErrLocked)
		if b.tries != tries {
			t.Errorf("wait %v: %d attempts, want %d", wait, b.tries, tries)
		}
	}
}

// TestNoWriteWithoutChange (07 CS-4): a sync that finds nothing new writes nothing, and still notices that another process
// changed the stored state.
func TestNoWriteWithoutChange(t *testing.T) {
	f := newFam(t)
	a := f.a
	v := a.sharedVault(t)
	all := func() error {
		_, err := a.e.Sync(f.w.ctx)
		_, verr := a.e.SyncVault(f.w.ctx, v)
		return errors.Join(err, verr)
	}
	ok(t, all())
	s := &countingStore{Store: a.store} // refuses every save
	a.e, _ = a.open(func(c *sync.Config) { c.Store = s })
	ok(t, all())
	other, err := a.open(func(*sync.Config) {})
	ok(t, err)
	ok(t, other.Persist())
	want(t, all(), sync.ErrStateChanged)
}
