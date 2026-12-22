package sync

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/internal/filelock"
)

// Several processes on one data directory (07 CS-4a, OI-324): a lock around every section that reads, changes and
// writes a file (Lock), and a check before a state file is replaced that it is still the one this holder read or wrote
// last (Guarded).

// Errors of a shared data directory.
const (
	// ErrLocked: another process holds the lock.
	ErrLocked Error = "sync: another process uses this data directory"
	// ErrStateChanged: the stored file is not the one this holder read or wrote last: another process wrote it, or it
	// was removed or replaced. Nothing was written. The holder's copy is outdated: open the state again.
	ErrStateChanged Error = "sync: the stored state was changed by another process"
	// ErrStateMissing: a holder that has stored a state finds none (07 CS-23). Nothing was written, so a restored file
	// is used as before.
	ErrStateMissing Error = "sync: the stored state of this device is missing"
)

// Locker is a Store that several processes may use. TryLock takes the named lock without waiting (ErrLocked if
// another holder has it) and returns the function that releases it. Names are file names of the store.
type Locker interface {
	TryLock(name string) (func(), error)
}

// lockPoll is the pause between two attempts to take a lock.
const lockPoll = 25 * time.Millisecond

// writeWait bounds the wait for the lock of a single write, which others hold only while they write.
const writeWait = 10 * time.Second

// lockWrite is the name of the lock around a single check and replacement of a guarded file.
const lockWrite = "write"

// Lock takes the named lock of a store and waits at most wait for it (ErrLocked after that, the context's error when
// it ends). A store that is no Locker belongs to one process alone and needs no lock.
func Lock(ctx context.Context, s Store, name string, wait time.Duration) (func(), error) {
	l, shared := s.(Locker)
	if !shared {
		return func() {}, nil
	}
	for left := wait; ; left -= lockPoll {
		release, err := l.TryLock(name)
		if !errors.Is(err, ErrLocked) {
			return release, err
		}
		if left <= 0 {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(lockPoll):
		}
	}
}

// TryLock implements Locker.
func (m *MemStore) TryLock(name string) (func(), error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.locks[name] {
		return nil, ErrLocked
	}
	m.locks[name] = true
	return func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		delete(m.locks, name)
	}, nil
}

// TryLock implements Locker with a lock file ".lock-<name>" in the directory, which holds nothing and stays there.
func (f FileStore) TryLock(name string) (func(), error) {
	if _, err := f.path(name); err != nil {
		return nil, err
	}
	release, err := filelock.Try(filepath.Join(f.Dir, ".lock-"+name))
	if errors.Is(err, filelock.ErrHeld) {
		return nil, ErrLocked
	}
	return release, err
}

// Guarded is one file of a store that its holder keeps in memory, changes and replaces as a whole (the client state,
// a machine's state). It remembers which content the holder saw last and never replaces any other (07 CS-4a): the
// second line behind the lock, for a process that does not take it or worked on without it.
type Guarded struct {
	store   Store
	name    string
	present bool   // the holder has read or written the file
	seen    Hash   // what it held then
	tried   []Hash // contents of writes that failed: each may have reached the disk (CS-4)
}

// NewGuarded returns the guarded file name of store, which Load reads.
func NewGuarded(store Store, name string) *Guarded { return &Guarded{store: store, name: name} }

// Load reads the file (ErrNotFound if there is none) and remembers its content.
func (g *Guarded) Load() ([]byte, error) {
	b, err := g.store.Load(g.name)
	if err == nil {
		g.adopt(b)
	}
	return b, err
}

// adopt makes the stored content b, which another holder wrote, the one this holder saw last.
func (g *Guarded) adopt(b []byte) { g.present, g.seen, g.tried = true, Hash(crypto.Hash(b)), nil }

// Check reports whether the file still holds what the holder read or wrote last (ErrStateChanged otherwise). The
// content of an own write that failed counts as well: the error may have come after the file was replaced.
func (g *Guarded) Check() error {
	_, err := g.compare()
	return err
}

// compare is Check; it also returns the stored content (nil without a file).
func (g *Guarded) compare() ([]byte, error) {
	b, err := g.store.Load(g.name)
	if errors.Is(err, ErrNotFound) {
		if g.present {
			return nil, ErrStateChanged
		}
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	h := Hash(crypto.Hash(b))
	if h == g.seen { // never the zero hash of a holder that has seen nothing
		return b, nil
	}
	if slices.Contains(g.tried, h) {
		return b, nil
	}
	return b, ErrStateChanged
}

// Save replaces the file with b if Check allows it. The check and the replacement happen under the store's write
// lock, so that no other guarded write falls between them.
func (g *Guarded) Save(b []byte) error {
	release, err := Lock(context.Background(), g.store, lockWrite, writeWait)
	if err != nil {
		return err
	}
	defer release()
	if err := g.Check(); err != nil {
		return err
	}
	if err := g.store.Save(g.name, b); err != nil {
		g.tried = append(g.tried, Hash(crypto.Hash(b)))
		return err
	}
	g.adopt(b)
	return nil
}
