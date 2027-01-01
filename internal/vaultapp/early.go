package vaultapp

import (
	"context"
	"errors"
	"maps"
	"slices"
	stdsync "sync"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// The view (07 CS-24) is a session that only answers reads while an operation holds App.mu and waits for the server: during
// every operation that asks it, what the session held when the operation began (showBefore), and already during an unlock the
// early view.
//
// The early view: an unlock shows the items at once from this device's own validated copy (a local session,
// offline.go) and runs the sign-in and the first sync afterwards. That first sync holds App.mu like every operation, so
// whatever writes, asks the server or reports on the account waits for it, as it waited for the unlock before. Only what reads
// single items answers from the early view meanwhile (peek). When the first sync ends, the app is in the state in which an
// unlock without an early view would have left it: on the synced session, on the local copy with the reason, or locked.

// errEarly is why a local session reads the device's own copy while the first sync runs.
var errEarly = errors.New("the first sync runs")

// earlyView holds the session that is shown meanwhile. Its mutex is taken after App.mu or without it, never
// before.
type earlyView struct {
	mu stdsync.Mutex
	s  *session // nil: none
}

// drop ends the view, wipes its session and returns what the user opened in it.
func (v *earlyView) drop() (recent []key) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.s != nil {
		recent = v.s.recent
		v.s.wipe()
		v.s = nil
	}
	return recent
}

// before is what the view of an operation reports instead of asking the engine, which the operation uses.
type before struct {
	status SyncStatus
	alerts []SecurityAlert
}

// showBefore lets peek answer from what the session holds now while an operation asks the server, so that reading and copying
// never wait for it (07 CS-24). The entries are never changed, only replaced in the index; the view has no keys and no engine.
// The function it returns ends the view; a.mu is held.
func (a *App) showBefore(s *session) (end func()) {
	v := &session{app: a, rec: s.rec, entries: maps.Clone(s.entries), favorites: maps.Clone(s.favorites), recent: slices.Clone(s.recent),
		stopped: maps.Clone(s.stopped), settings: s.settings, waiting: s.waiting, moreWaiting: s.moreWaiting, report: s.report, findings: s.findings,
		before: &before{status: a.syncStatusLocked(), alerts: s.alertList()}}
	for _, i := range s.vaults {
		v.vaults = append(v.vaults, ptr(*i))
	}
	a.early.mu.Lock()
	if !a.gate.requested() { // Lock drops the view only after its request
		a.early.s = v
	}
	a.early.mu.Unlock()
	return func() {
		if recent := a.early.drop(); a.s != nil && recent != nil {
			a.s.recent = recent
		}
	}
}

// handOn gives a new online session what the view read from the device's copy: the copy itself, and the opened entries, which
// are not verified and decrypted again.
func (v *earlyView) handOn(s *session, c *devicelayer.OfflineCopy) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.s != nil && v.s.before == nil {
		c.Use(v.s.conn.(offlineConn).Replay)
		s.opened = maps.Clone(v.s.opened)
	}
}

// peek is with for what only reads items: while an operation asks the server, fn gets the session of the view.
func peek[T any](a *App, fn func(s *session) (T, error)) (T, error) {
	a.early.mu.Lock()
	if s := a.early.s; s != nil {
		defer a.early.mu.Unlock()
		return fn(s)
	}
	a.early.mu.Unlock()
	return with(a, fn)
}

// peeks is peek for a binding.
func peeks[T any](b *Bindings, fn func(s *session) (T, error)) (T, error) {
	return run(b, func(context.Context) (T, error) { return peek(b.app, fn) })
}

// opening unlocks: open returns the device's record and its platform secret, which the unlock takes over. done runs on the
// session that is open after the first sync. With an early view opening returns before that sync, and OnSynced tells how it
// ended.
func (a *App) opening(ctx context.Context, open func(context.Context) (*record, crypto.Secret, error), done func()) error {
	defer a.tellLock()
	a.mu.Lock()
	if a.s != nil {
		a.mu.Unlock()
		return nil
	}
	c, end := a.interruptible(ctx)
	defer end()
	rec, ps, err := open(c)
	finish := func(ctx context.Context) error {
		if err != nil {
			return err
		}
		if err := a.finishUnlock(ctx, rec, ps); err != nil {
			return err
		}
		done()
		return nil
	}
	if err == nil && a.showEarly(c, rec, ps) {
		go a.firstSync(context.WithoutCancel(ctx), finish)
		return nil
	}
	defer a.mu.Unlock()
	return a.unlocking(c, finish)
}

// showEarly opens the early view if the host hears of the end of the first sync and the device's own copy gives one; a.mu is
// held. A device whose setup or state is not complete has no copy and waits for the server.
func (a *App) showEarly(ctx context.Context, rec *record, ps crypto.Secret) bool {
	if a.cfg.OnSynced == nil {
		return false
	}
	k, err := account.DeviceKEK(ps, rec.Authority)
	invariant(err) // the key store returns 32 bytes
	saved, err := devicelayer.OpenSaved(k, rec.Authority, rec.Saved)
	if err != nil {
		return false // finishUnlock says why
	}
	s, err := a.openLocal(rec, ps, k, saved, errEarly)
	if err != nil {
		return false
	}
	if _, err := s.refresh(ctx); err != nil {
		s.wipe()
		return false
	}
	if errors.Is(s.writable(), devicelayer.ErrOffline) { // nothing else speaks against it: a save waits for the first sync
		for _, v := range s.vaults {
			v.writable = s.mayWrite(v.id)
		}
	}
	a.early.mu.Lock()
	defer a.early.mu.Unlock()
	if a.gate.requested() { // Lock drops the view only after its request
		s.wipe()
		return false
	}
	a.early.s = s
	a.unlocked.Store(true)
	a.startIdle()
	return true
}

// firstSync is the rest of an unlock after its early view; it holds a.mu, which opening took, and releases it.
func (a *App) firstSync(ctx context.Context, finish func(context.Context) error) {
	err := a.unlocking(ctx, finish)
	if a.s == nil {
		a.lockLocked() // the idle timer of the view
		a.unlocked.Store(false)
	}
	recent := a.early.drop()
	if a.s != nil {
		a.s.recent = recent
	}
	a.mu.Unlock()
	a.tellLock()
	switch {
	case err == nil:
		a.cfg.OnSynced("")
	case codeOf(err) != CodeCancelled: // a lock needs no reason
		a.cfg.OnSynced(string(codeOf(err)))
	}
}
