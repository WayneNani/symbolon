package main

import (
	"context"
	"errors"
	"time"

	"github.com/WayneNani/symbolon/core/sync"
)

// The lock on the data directory (07 CS-4a, OI-324). Commands of several processes (two shells, a running
// 'symbolon ssh-agent') share one device: each works on the state as it is stored now and holds the lock until it has
// written the state back. A command holds it from the moment it reads the device until it ends, except while it waits
// for the user or another device (env.unlocked): a question that stays open for minutes stops no other command. After
// such a wait the command looks whether another one changed the state in the meantime. If so it either opens the
// device again and goes on (hold.reopen, for commands that take everything they use from the device afterwards) or
// ends with the request to run it again, before it has written anything.

// lockSession is the name of the lock.
const lockSession = "session"

// The waits for the lock; variables for the tests.
var (
	lockWait   = 30 * time.Second // how long a command waits
	lockNotice = 2 * time.Second  // after which time it says so
	agentWait  = 2 * time.Second  // how long the SSH agent waits, which can sync later
)

// lock takes the lock of the data directory, waiting at most lockWait for it (sync.ErrLocked).
func (h *home) lock(ctx context.Context, e *env) (func(), error) {
	first := min(lockNotice, lockWait)
	release, err := sync.Lock(ctx, h.files(), lockSession, first)
	if !errors.Is(err, sync.ErrLocked) {
		return release, err
	}
	fmtNotice(e, "waiting for another symbolon command that works on this data directory...")
	return sync.Lock(ctx, h.files(), lockSession, lockWait-first)
}

// hold is a lock that the command holds while it does not wait for the user.
type hold struct {
	release func()
	take    func() error // takes the lock again
	check   func() error // looks at the state after a wait; nil while a device is being set up
	reopen  bool         // the command goes on with a state that changed while it waited
}

// hold takes the lock of h for the rest of the command.
func (e *env) hold(ctx context.Context, h *home) (*hold, error) {
	k := &hold{}
	k.take = func() (err error) {
		k.release = func() {}
		release, err := h.lock(ctx, e)
		if err == nil {
			k.release = release
		}
		return err
	}
	if err := k.take(); err != nil {
		return nil, err
	}
	e.holds = append(e.holds, k)
	return k, nil
}

// setUp takes the lock of h for a command that is about to store a new device or machine there, and checks that no
// other command has stored one since it started.
func (e *env) setUp(ctx context.Context, h *home) error {
	if err := h.create(); err != nil {
		return err
	}
	if _, err := e.hold(ctx, h); err != nil {
		return err
	}
	return h.requireEmpty()
}

// unlock releases every lock; the command writes nothing afterwards.
func (e *env) unlock() {
	for _, k := range e.holds {
		k.release()
	}
	e.holds = nil
}

// unlocked runs fn, which waits for the user or another device, without the locks. An error from the locks or the
// states behind them ends the command: every later wait returns it at once, and run reports it.
func (e *env) unlocked(fn func() error) error {
	if e.lost != nil {
		return e.lost
	}
	for _, k := range e.holds {
		k.release()
	}
	err := fn()
	for _, k := range e.holds {
		if e.lost = k.take(); e.lost != nil {
			return e.lost
		}
		if k.check == nil {
			continue
		}
		if e.lost = k.check(); e.lost != nil {
			return e.lost
		}
	}
	return err
}
