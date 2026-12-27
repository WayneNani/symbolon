package vaultapp

import (
	"context"
	"errors"

	"github.com/WayneNani/symbolon/core/sync"
)

// The stored client state (07 CS-4a, CS-23; OI-326), with the choices of the CLI:
//
//   - Missing: a device stores its first state before its record, so a record without a state means that the state was
//     lost. The unlock ends with CodeStateMissing and writes nothing: a restored file counts as before. Only after
//     StartNewState does the next unlock take over what the server serves now; the device is unconfirmed then (UC-2).
//   - Changed: another process wrote the state (the engine checks before every write). Nothing of the operation is
//     kept; the app opens the state again and goes on with it, unless it is older than the one this app holds.

// StartNewState makes the next unlock start a new client state, after the user chose it: allowed only while the app is
// locked and the state of its device is missing. A state that comes back before the unlock is used as it is.
func (a *App) StartNewState() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.s != nil {
		return CodeInvalid
	}
	if _, err := a.loadRecord(); err != nil {
		return err
	}
	_, err := a.syncStore().Load(sync.StateFile)
	if err == nil {
		return CodeInvalid
	}
	if !errors.Is(err, sync.ErrNotFound) {
		return err
	}
	a.newState = true
	return nil
}

// reopenLocked opens the state again after another process changed it (sync.ErrStateChanged), with the device record as
// it is stored now; a.mu is held. A state older than the one this app holds is not taken over: it would lower the
// marks. When it fails, the open session and what it validated stay, and the error is returned.
func (a *App) reopenLocked(ctx context.Context) error {
	old := a.s
	rec, err := a.loadRecord()
	if err != nil {
		return err
	}
	s, err := a.open(ctx, rec, old.ps, false)
	if err != nil {
		return err
	}
	if s.local != nil {
		err = s.local
	} else if s.eng.State().Counter < old.eng.State().Counter {
		err = sync.ErrStateChanged
	}
	if err != nil {
		s.wipe()
		return err
	}
	return a.replaceLocked(ctx, s)
}

// replaceLocked syncs the new session s and puts it in the place of the open one; a.mu is held. When the sync fails, s
// is dropped and the open session stays.
func (a *App) replaceLocked(ctx context.Context, s *session) error {
	old := a.s
	failed, err := s.refresh(ctx)
	if err == nil {
		err = s.reanchorPending(ctx)
	}
	s.flush()
	if err != nil {
		s.wipe()
		return err
	}
	s.ps, old.ps = old.ps, nil
	old.wipe()
	a.lockSeq++ // a dialog of the old session does not go on in the new one
	a.setSession(s)
	a.status.failed, a.status.problem, a.status.last = failed, nil, a.cfg.Clock.Now()
	return nil
}

// StartNewState is App.StartNewState: the user gave up the missing state of this device (after "state-missing"); the
// next unlock takes over what the server serves, and the device has to be confirmed again.
func (b *Bindings) StartNewState() error {
	return do(b, func(context.Context) error { return b.app.StartNewState() })
}
