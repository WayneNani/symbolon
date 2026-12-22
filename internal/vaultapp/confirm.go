package vaultapp

import (
	"context"
	"errors"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// Head confirmation in the app (05 §3.1, 07 §4; OI-75), the CLI's `symbolon confirm` and `confirm --accept`. On an
// unconfirmed device (joined with a recovery code) StartConfirmation shows a code and AwaitConfirmation waits for a
// confirmed device of the account; then the recovery is completed (05 §4 step 9: the used code is removed, the
// account rotates, the code is revoked at the server, RV-5). On a confirmed device GetConfirmationRequest shows who
// asks for the code typed there, and ApproveConfirmation answers exactly that request. The confirmation by history
// (CF-5) stays with the CLI.

// ConfirmRequestView is the device that asks for a confirmation and the authority that added it, as the confirming
// device's validated log names them.
type ConfirmRequestView struct {
	DeviceID    string `json:"deviceId"`
	DeviceName  string `json:"deviceName"`
	AddedByID   string `json:"addedById"`
	AddedByName string `json:"addedByName"`
	// AddedByKind is "device", "passkey" or "recovery".
	AddedByKind string `json:"addedByKind"`
}

// confirmWait is a confirmation of this device that waits for the other device.
type confirmWait struct {
	cs      *account.ConfirmSession
	poll    []byte
	ctx     context.Context
	cancel  context.CancelFunc
	waiting bool
}

// startConfirmation starts the head confirmation of an unconfirmed device and returns its code.
func (s *session) startConfirmation(ctx context.Context) (PairingCode, error) {
	s.stopConfirmation()
	cs, err := s.d.StartConfirmation()
	if err != nil {
		return PairingCode{}, err // confirmed already (account.ErrState)
	}
	poll, err := sync.StartConfirmation(ctx, s.conn, cs)
	if err != nil {
		return PairingCode{}, err
	}
	cctx, cancel := context.WithCancel(context.Background())
	s.confirm = &confirmWait{cs: cs, poll: poll, ctx: cctx, cancel: cancel}
	return PairingCode{Code: cs.Code()}, nil
}

// stopConfirmation ends a waiting confirmation: a running AwaitConfirmation returns CodeCancelled.
func (s *session) stopConfirmation() {
	if s.confirm == nil {
		return
	}
	s.confirm.cancel()
	s.confirm = nil
}

// AwaitConfirmation polls until a confirmed device answered, the pairing timeout passed, the user cancelled or the app
// locked. The mutex is held only for each poll. A confirmed device completes its recovery (completeRecovery).
func (a *App) AwaitConfirmation(ctx context.Context) error {
	a.mu.Lock()
	s, err := a.session()
	if err != nil {
		a.mu.Unlock()
		return err
	}
	w := s.confirm
	if w == nil {
		a.mu.Unlock()
		return CodeNotFound
	}
	if w.waiting {
		a.mu.Unlock()
		return CodeInvalid
	}
	w.waiting = true
	a.mu.Unlock()
	deadline := a.cfg.Clock.Now().Add(pairingTimeout)
	for {
		done, err := a.pollConfirmation(ctx, s, w)
		if done {
			return err
		}
		if !a.cfg.Clock.Now().Before(deadline) {
			a.endConfirmation(s, w)
			return CodeCancelled
		}
		// A cancel or the lock ends the sleep early; the next poll tells which (it asks the server only while the
		// confirmation is still the session's).
		_ = a.cfg.Clock.Sleep(w.ctx, pollInterval)
	}
}

// pollConfirmation asks once whether the confirmation arrived; done reports the end of the wait.
func (a *App) pollConfirmation(ctx context.Context, s *session, w *confirmWait) (bool, error) {
	defer a.tellLock() // the completed recovery may have locked (RB-4)
	a.mu.Lock()
	defer a.mu.Unlock()
	ctx, end := a.interruptible(ctx)
	defer end()
	if a.s != s {
		return true, CodeLocked
	}
	if s.confirm != w {
		return true, CodeCancelled
	}
	conflicts, err := s.eng.FinishConfirmation(ctx, w.cs, w.poll)
	if errors.Is(err, sync.ErrNotReady) {
		return false, nil
	}
	s.stopConfirmation()
	if err != nil {
		return true, err
	}
	if err := s.keyConflicts(conflicts); err != nil {
		return true, err
	}
	if err := s.save(); err != nil {
		return true, err
	}
	a.syncLocked(ctx) // syncs as a confirmed device and completes the recovery
	return true, a.status.problem
}

// endConfirmation forgets the confirmation w if it is still the session's.
func (a *App) endConfirmation(s *session, w *confirmWait) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if s.confirm == w {
		s.stopConfirmation()
	}
}

// completeRecovery finishes a recovery once the device is confirmed (05 §4 step 9, UC-4), as the CLI: the org logs
// are synced (the positions the re-anchoring compares with, AN-2), the used code is removed, the account rotates,
// the code is revoked at the server (RV-5) and every log is re-anchored. Nothing to do without a recovery in
// progress or on an unconfirmed device.
func (s *session) completeRecovery(ctx context.Context) error {
	used := s.d.Saved().Recovery
	if used == nil {
		return nil
	}
	if s.d.Status() != account.StatusConfirmed {
		return nil
	}
	if err := s.syncOrgs(ctx); err != nil {
		return err
	}
	out, err := s.d.CompleteRecovery(s.eng.VaultLog(s.personal()))
	if err != nil {
		return err
	}
	return s.rotatePublish(ctx, out, *used)
}

// syncOrgs syncs the org logs of the directory's org records; an org whose log waits for an anchor, that the account
// cannot read or that the server no longer serves to it is skipped, as in the CLI.
func (s *session) syncOrgs(ctx context.Context) error {
	for _, o := range s.anchorOrgs() {
		_, err := s.eng.SyncOrg(ctx, o.ID)
		if skippableOrg(err) {
			continue
		}
		return err
	}
	return nil
}

// skippableOrg reports whether an org log that did not sync may be left out of the recovery's re-anchoring.
func skippableOrg(err error) bool {
	if err == nil {
		return true
	}
	if errors.Is(err, logs.ErrAnchorPending) {
		return true
	}
	if errors.Is(err, logs.ErrUnauthorised) {
		return true
	}
	return devicelayer.OrgRefused(err)
}

// confirmRequest looks up the request of a confirmation code without answering it.
func (s *session) confirmRequest(ctx context.Context, code string) (ConfirmRequestView, error) {
	if err := s.writable(); err != nil {
		return ConfirmRequestView{}, err
	}
	var v ConfirmRequestView
	err := s.eng.ApproveConfirmation(ctx, s.d, code, func(r *account.ConfirmRequest) bool {
		v = ConfirmRequestView{DeviceID: r.Device.ID.String(), DeviceName: s.authorityName(r.Device),
			AddedByID: r.AddedBy.ID.String(), AddedByName: s.authorityName(r.AddedBy), AddedByKind: string(r.AddedBy.Kind)}
		return false
	})
	if errors.Is(err, sync.ErrDeclined) {
		return v, nil
	}
	return ConfirmRequestView{}, err
}

// approveConfirmation answers the request of code if it still names the device the user saw.
func (s *session) approveConfirmation(ctx context.Context, code, deviceID string) error {
	if err := s.writable(); err != nil {
		return err
	}
	err := s.eng.ApproveConfirmation(ctx, s.d, code, func(r *account.ConfirmRequest) bool {
		return r.Device.ID.String() == deviceID
	})
	if errors.Is(err, sync.ErrDeclined) {
		return CodeIntegrity // the request changed after it was shown
	}
	return err
}

// StartConfirmation starts the head confirmation of this (unconfirmed) device and returns the code to type on a
// confirmed device; "invalid" on a confirmed device.
func (b *Bindings) StartConfirmation() (PairingCode, error) {
	return on(b, func(ctx context.Context, s *session) (PairingCode, error) { return s.startConfirmation(ctx) })
}

// AwaitConfirmation waits for the confirmed device; then this device is confirmed and its recovery completed.
func (b *Bindings) AwaitConfirmation() error { return do(b, b.app.AwaitConfirmation) }

// CancelConfirmation stops a waiting confirmation.
func (b *Bindings) CancelConfirmation() error {
	_, err := on(b, func(_ context.Context, s *session) (struct{}, error) {
		s.stopConfirmation()
		return struct{}{}, nil
	})
	return err
}

// GetConfirmationRequest shows which device asks for the confirmation code typed on this (confirmed) device.
func (b *Bindings) GetConfirmationRequest(code string) (ConfirmRequestView, error) {
	return on(b, func(ctx context.Context, s *session) (ConfirmRequestView, error) {
		return s.confirmRequest(ctx, code)
	})
}

// ApproveConfirmation confirms the device the request named (deviceId from GetConfirmationRequest).
func (b *Bindings) ApproveConfirmation(code, deviceID string) error {
	_, err := on(b, func(ctx context.Context, s *session) (struct{}, error) {
		return struct{}{}, s.approveConfirmation(ctx, code, deviceID)
	})
	return err
}
