package vaultapp

import (
	"context"
	"errors"
	stdsync "sync"
	"time"

	"github.com/WayneNani/symbolon/core/sync"
)

// Locking without waiting (07 KS-5a). App.mu serialises the operations, and many of them ask the server while they
// hold it. Lock must not wait for a server, a dialog or the key store, so it first cancels the context every such
// operation runs under and only then takes the mutex: the operation ends as after a lost connection, the next unlock
// resumes what it left (the journal of a rotation, pending revocations and anchors), and its result is dropped.
//
// Setting up a device is the exception: while an account is created, recovered or paired there is no unlocked vault,
// but breaking off would throw away a device the server may already know. Lock does not wait for it either: it leaves
// a note, and the setup locks the app itself as soon as it is done.
//
// Dialogs never run under App.mu, with one exception: the question about a damaged chain of item changes (broken.go) is
// part of the operation that asks, because whoever is being removed could change the chain between two operations. A lock
// ends it like a server call.
type lockGate struct {
	mu     stdsync.Mutex
	ctx    context.Context // the operations' context until the next lock
	cancel context.CancelFunc
	// waiting counts the locks between cancelling and having locked; while there is one, new operations get the
	// cancelled context, so that none of those queued on App.mu before the lock can hold it up.
	waiting int
	served  *stdsync.Cond // waiting became 0
	setup   bool          // a device is being set up under App.mu
	noted   bool          // a lock came during the setup
}

func newLockGate() *lockGate {
	g := &lockGate{}
	g.ctx, g.cancel = context.WithCancel(context.Background())
	g.served = stdsync.NewCond(&g.mu)
	return g
}

// request cancels the running operations; the caller then takes App.mu, locks and calls done. It reports false when
// a setup is running, which locks at its end: the caller must not wait for App.mu then.
func (g *lockGate) request() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.setup {
		g.noted = true
		return false
	}
	g.waiting++
	g.cancel()
	return true
}

// done ends a request: with the last one, new operations get a fresh context.
func (g *lockGate) done() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.waiting--
	if g.waiting == 0 {
		g.ctx, g.cancel = context.WithCancel(context.Background())
		g.served.Broadcast()
	}
}

// requested reports whether a lock came since the caller took App.mu, or waited for it already; the caller still holds
// it, so the lock is not done. Only this tells it reliably: request counts the lock before it cancels anything, while the
// contexts of join are cancelled one by one in goroutines of their own, so an operation may have ended because of the
// lock when the context of its caller does not show it yet.
func (g *lockGate) requested() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.waiting > 0
}

// join returns ctx, which a lock cancels as well. end releases it.
func (g *lockGate) join(ctx context.Context) (c context.Context, end func()) {
	g.mu.Lock()
	lock := g.ctx
	g.mu.Unlock()
	c, cancel := context.WithCancel(ctx)
	if lock.Err() != nil {
		cancel() // at once: AfterFunc would run cancel in a goroutine of its own
	}
	stop := context.AfterFunc(lock, cancel)
	return c, func() { stop(); cancel() }
}

// beginSetup marks a setup; false while a lock waits for App.mu, which the caller holds.
func (g *lockGate) beginSetup() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.waiting > 0 {
		return false
	}
	g.setup = true
	return true
}

// opened ends the part of a setup that must not break off, because its session is open now: from here on a lock
// cancels it like any other operation. The context it returns is cancelled already if a lock came before.
func (g *lockGate) opened(ctx context.Context) (context.Context, func()) {
	g.mu.Lock()
	g.setup = false
	noted := g.noted
	g.mu.Unlock()
	c, end := g.join(ctx)
	if noted {
		end()
	}
	return c, end
}

// endSetup ends a setup and reports whether a lock came during it.
func (g *lockGate) endSetup() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	noted := g.noted
	g.setup, g.noted = false, false
	return noted
}

// waitServed waits until no lock waits for App.mu.
func (g *lockGate) waitServed() {
	g.mu.Lock()
	defer g.mu.Unlock()
	for g.waiting > 0 {
		g.served.Wait()
	}
}

// interruptible returns the context for the server calls of an operation that holds a.mu: the next lock cancels it.
func (a *App) interruptible(ctx context.Context) (context.Context, func()) { return a.gate.join(ctx) }

// online runs fn on the unlocked session under the mutex with a context that a lock cancels. When a lock came
// meanwhile the result is dropped, also a complete one: nothing leaves the app after the lock was asked for. When
// another process changed the client state, the app opens it again, for the next call.
func online[T any](a *App, ctx context.Context, fn func(ctx context.Context, s *session) (T, error)) (T, error) {
	defer a.tellLock() // fn may have locked the app itself (rotatePublish)
	a.mu.Lock()
	defer a.mu.Unlock()
	c, end := a.interruptible(ctx)
	defer end()
	var zero T
	s, err := a.session()
	if err != nil {
		return zero, err
	}
	defer a.showBefore(s)()
	v, err := fn(c, s)
	if errors.Is(err, sync.ErrStateChanged) && a.s == s {
		a.status.problem = a.reopenLocked(c) // the operation failed all the same; the user repeats it on the new state
		a.agentSyncedLocked(a.status.problem)
	}
	if a.gate.requested() {
		return zero, CodeLocked
	}
	return v, err
}

// setUp runs fn, a step of setting up this device (an account, a recovery, a pairing), under the mutex. A lock does
// not break it off and does not wait for it (lockGate); it is carried out when fn returned. With a device that is
// unlocked already fn has nothing to set up and runs like any other operation.
func setUp[T any](a *App, ctx context.Context, fn func(ctx context.Context) (T, error)) (T, error) {
	defer a.tellLock()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.s != nil {
		c, end := a.interruptible(ctx)
		defer end()
		return fn(c)
	}
	for !a.gate.beginSetup() {
		a.mu.Unlock()
		a.gate.waitServed()
		a.mu.Lock()
	}
	defer func() {
		if a.gate.endSetup() {
			a.lockLocked()
		}
	}()
	return fn(ctx)
}

// setSession makes s the unlocked session (nil: locked); a.mu is held.
func (a *App) setSession(s *session) {
	a.s = s
	a.unlocked.Store(s != nil)
}

// tellLock tells the host the lock state if it changed since it was told last, and clears a copied value while the
// app is locked. It runs without a.mu: neither the host nor another program that owns the clipboard and does not
// answer can hold up a lock. Two changes at the same time are told one after the other, the current state last.
func (a *App) tellLock() {
	a.tellMu.Lock()
	defer a.tellMu.Unlock()
	open := a.isOpen()
	if open != a.told {
		a.told = open
		if open {
			a.passkeys.unlocked()
			a.cfg.OnLock(Unlocked)
		} else {
			a.cfg.OnLock(Locked)
		}
	}
	if !open {
		a.clip.clear()
	}
}

// idleTimer calls due after a time in which nothing restarted it: the lock after a time without a call of the UI, a sync after
// a time without one. It has a mutex of its own: a call restarts it also while a long operation holds App.mu.
type idleTimer struct {
	mu    stdsync.Mutex
	clock Clock
	after time.Duration
	due   func()
	timer Timer
	gen   uint64
}

// start starts the timer anew, with after as the new time.
func (t *idleTimer) start(after time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.after = after
	t.restart()
}

func (t *idleTimer) restart() {
	if t.timer != nil {
		t.timer.Stop()
	}
	t.gen++
	gen := t.gen
	t.timer = t.clock.AfterFunc(t.after, func() { t.fire(gen) })
}

// touch restarts a running timer.
func (t *idleTimer) touch() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.timer != nil {
		t.restart()
	}
}

func (t *idleTimer) stop() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.timer != nil {
		t.timer.Stop()
		t.timer = nil
	}
}

// fire calls due unless the timer of gen was restarted or stopped since.
func (t *idleTimer) fire(gen uint64) {
	t.mu.Lock()
	stale := t.timer == nil || t.gen != gen
	if !stale {
		t.timer = nil
	}
	t.mu.Unlock()
	if !stale {
		t.due()
	}
}
