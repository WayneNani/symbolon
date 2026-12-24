package vaultapp

import (
	"context"
	"errors"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// New recovery codes in the app (05 §7, OI-75), in two steps as the CLI's `symbolon recovery-codes new`, but with the
// codes shown before anything is signed: NewRecoveryCodes generates an unsigned set (account.RecoverySet), checks
// that it could be stored now and returns its sheet once; ConfirmRecoveryCodes takes one code typed back (CD-3),
// signs the set and publishes it like the CLI (a rotation with the journal, RB-4, and the server-side revocation of
// the old codes, RV-5; without old codes only the additions). DiscardRecoveryCodes, the lock and three wrong codes
// drop the set; it never reaches the disk.

// maxCodeAttempts is how often a code may be typed back before the set is dropped (as the CLI's three prompts).
const maxCodeAttempts = 3

// RecoverySheet is the sheet of a new recovery-code set (RC-K2): the codes and what a device that recovers with one
// needs (05 §4): server, handle, the account fingerprint and the account's RP ID.
type RecoverySheet struct {
	Codes       []string `json:"codes"`
	Server      string   `json:"server"`
	Handle      string   `json:"handle"`
	Fingerprint string   `json:"fingerprint"`
	RPID        string   `json:"rpId"`
	// Replaces is the number of active codes the set replaces: they stop working and the account keys rotate.
	Replaces int `json:"replaces"`
}

// RecoveryCodesResult is the outcome of a typed-back code.
type RecoveryCodesResult struct {
	// Stored is true when the code was one of the set and the set is stored.
	Stored bool `json:"stored"`
	// AttemptsLeft is the number of further codes the set takes; 0 with Stored false: the set was dropped.
	AttemptsLeft int `json:"attemptsLeft"`
	// Removed is the number of old codes the set replaced.
	Removed int `json:"removed"`
}

// pendingCodes is the unsigned set of a session and the wrong codes typed so far.
type pendingCodes struct {
	set      *account.RecoverySet
	attempts int
}

// dropCodes wipes the unsigned set of the session, if any.
func (s *session) dropCodes() {
	if s.codes == nil {
		return
	}
	s.codes.set.Wipe()
	s.codes = nil
}

// activeCodes counts the active recovery authorities.
func (s *session) activeCodes() int {
	n := 0
	for _, a := range s.d.Log().Authorities() {
		if a.Kind != logs.AuthorityRecovery {
			continue
		}
		if a.Removed {
			continue
		}
		n++
	}
	return n
}

// newRecoveryCodes replaces an unsigned set of the session by a new one and returns its sheet. It refuses, before
// any code exists, what the signing would refuse (account.Device.CheckRecoveryCodes).
func (s *session) newRecoveryCodes() (RecoverySheet, error) {
	s.dropCodes()
	if err := s.d.CheckRecoveryCodes(s.eng.VaultLog(s.personal())); err != nil {
		return RecoverySheet{}, err
	}
	set := account.NewRecoverySet()
	s.codes = &pendingCodes{set: set}
	return RecoverySheet{Codes: set.Codes(), Server: s.rec.Server, Handle: s.rec.Handle,
		Fingerprint: crypto.Fingerprint(s.d.Log().GenesisKid()), RPID: s.eng.RPID(), Replaces: s.activeCodes()}, nil
}

// confirmRecoveryCodes checks a typed-back code and, when it is one of the set, signs and publishes the set.
func (s *session) confirmRecoveryCodes(ctx context.Context, typed string) (RecoveryCodesResult, error) {
	p := s.codes
	if p == nil {
		return RecoveryCodesResult{}, CodeNotFound
	}
	if !p.set.Contains(typed) {
		p.attempts++
		left := maxCodeAttempts - p.attempts
		if left == 0 {
			s.dropCodes()
		}
		return RecoveryCodesResult{AttemptsLeft: left}, nil
	}
	defer s.dropCodes()
	out, removed, err := s.d.ReplaceRecoveryCodesWith(p.set, s.eng.VaultLog(s.personal()))
	if err != nil {
		return RecoveryCodesResult{}, err
	}
	if removed == nil {
		if err := s.publish(ctx, out); err != nil {
			return RecoveryCodesResult{}, err
		}
		return RecoveryCodesResult{Stored: true}, nil
	}
	if err := s.rotatePublish(ctx, out, removed...); err != nil {
		return RecoveryCodesResult{}, err
	}
	return RecoveryCodesResult{Stored: true, Removed: len(removed)}, nil
}

// publish uploads an account operation without a rotation and saves the device record. A failed upload returns the
// device to the acknowledged state (05 §18): the operation is not retried, the user starts it again.
func (s *session) publish(ctx context.Context, out *account.Output) error {
	if err := s.eng.Publish(ctx, out); err != nil {
		invariant(s.d.Discard()) // the account's genesis is acknowledged (the device signed in)
		return err
	}
	return s.save()
}

// rotatePublish uploads a rotation of this device with the journal, revokes the removed authorities at the server
// and re-anchors (05 §6, RB-4, RV-5, AN-2). An upload that broke off locks the app: the device state here is ahead
// of the server, and the next unlock restores from the server and the journal (RB-4). An upload that the server
// acknowledged and did not keep (04 SY-9) does not lock, so that the user reads that nothing was stored: the device goes
// back to the acknowledged state (RB-3); the journal stays for a server that serves the rotation later after all.
func (s *session) rotatePublish(ctx context.Context, out *account.Output, removed ...logs.ID) error {
	return s.rotatePublishThen(ctx, out, func() error { return nil }, removed...)
}

// rotatePublishThen is rotatePublish with further server calls after the revocation and before the re-anchoring (12
// EA-23); their error is returned after the re-anchoring, which does not depend on them.
func (s *session) rotatePublishThen(ctx context.Context, out *account.Output, then func() error,
	removed ...logs.ID) error {
	if err := s.layer().RotateUpload(ctx, out, removed...); err != nil {
		if errors.Is(err, sync.ErrNotStored) {
			invariant(s.d.Discard()) // the account's genesis is acknowledged (the device signed in)
			return err
		}
		if errors.Is(err, devicelayer.ErrNotStarted) {
			return errors.Join(err, then()) // a veto must not wait for an update of the server
		}
		if j, _ := devicelayer.LoadJournal(s.app.files()); j != nil {
			s.app.lockLocked()
			return CodeUnavailable
		}
		s.reanchor = true // uploaded; only the revocation is pending (retried by every sync)
		return err
	}
	s.reanchor = true // until it succeeds, every sync tries again
	after := then()
	if _, err := s.refresh(ctx); err != nil {
		return err
	}
	return errors.Join(s.asking(ctx, func() error { return s.reanchorPending(ctx) }), after)
}

// NewRecoveryCodes creates an unsigned recovery-code set and returns its sheet; the codes leave Go only here, once
// per set, and count against the limit of secrets (secretWindows). An earlier unsigned set is dropped.
func (b *Bindings) NewRecoveryCodes() (RecoverySheet, error) {
	return on(b, func(_ context.Context, s *session) (RecoverySheet, error) {
		if err := b.app.allowSecret(); err != nil {
			return RecoverySheet{}, err
		}
		return s.newRecoveryCodes()
	})
}

// ConfirmRecoveryCodes takes one code of the sheet typed back and stores the set (CD-3); a wrong code is counted,
// the third drops the set. An upload that broke off locks the app (the next unlock completes the rotation).
func (b *Bindings) ConfirmRecoveryCodes(code string) (RecoveryCodesResult, error) {
	return on(b, func(ctx context.Context, s *session) (RecoveryCodesResult, error) {
		return s.confirmRecoveryCodes(ctx, code)
	})
}

// DiscardRecoveryCodes drops the unsigned set (the user cancelled).
func (b *Bindings) DiscardRecoveryCodes() error {
	_, err := on(b, func(_ context.Context, s *session) (struct{}, error) {
		s.dropCodes()
		return struct{}{}, nil
	})
	if errors.Is(err, CodeLocked) {
		return nil // the lock dropped the set already
	}
	return err
}
