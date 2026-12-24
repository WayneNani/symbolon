package devicelayer

import (
	"context"
	"errors"
	"fmt"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// What follows an entry that takes rights away in a vault (05 RV-7, 04 HD-10): the rotation, also when the operation
// that removed somebody broke off before it, and the closing head, an empty head at the new position of the vault log, if
// a client from before 04 HD-12 appended the entry without the head it cuts the chain at.
// Both are owed by the validated log and the accepted head, not by a record of this device: whichever device of an
// admin (the rotation) or of a writer (the head) syncs next completes them.

// ErrRotationOutstanding: a removal from a vault waits for its rotation, and this account is no admin that could append
// it. What is written until then can be read with the key the removed principal held; writing is not refused (05
// RV-7), so the clients show it.
var ErrRotationOutstanding = errors.New("somebody was removed from the vault, but its key was not changed yet: they may " +
	"still be able to read what is written now; the client of a vault admin changes the key on its next run")

// noticeRotated reports a rotation this device completed.
const noticeRotated = "the key of a vault was changed: an earlier removal from it had not been completed"

// SettleVault completes, on every sync of a vault, what a removal left open: the rotation if the own account is an
// admin (sync.ErrRotationPending when it fails), and the closing head if it writes. A vault whose rotation only another
// account can append gets the closing head and is reported with ErrRotationOutstanding. The vault must be synced. Only
// a writable device writes; on any other it does nothing.
func (s *Session) SettleVault(ctx context.Context, vault logs.ID) error {
	if s.Writable() != nil {
		return nil
	}
	if err := s.PrepareWrite(ctx, vault); err != nil {
		return err
	}
	if err := s.CloseVault(ctx, vault); err != nil {
		return err
	}
	if pending, _ := s.Eng.OwesRotation(vault); pending {
		return ErrRotationOutstanding
	}
	return nil
}

// PrepareWrite completes a pending rotation of a vault the own account administers before new revisions are sealed
// for it (05 RV-7), and syncs the vault to the new epoch. If the rotation fails, nothing may be written
// (sync.ErrRotationPending with the cause). For any other vault it does nothing and reads only the engine's copy.
// A device that knows of another device's rotation from the account log, but whose sync did not get the new account key
// or the wrap of the new identity, cannot sign for the account: the identity is loaded first, or nothing is written.
func (s *Session) PrepareWrite(ctx context.Context, vault logs.ID) error {
	if _, err := s.Eng.CurrentIdentity(ctx, s.D); err != nil {
		return err
	}
	if _, own := s.Eng.OwesRotation(vault); !own {
		return nil
	}
	done, err := s.Eng.CompleteVaultRotation(ctx, s.D, vault)
	if err != nil {
		return fmt.Errorf("%w: %w", sync.ErrRotationPending, err)
	}
	if done {
		s.Notice(noticeRotated)
	}
	return s.SyncVault(ctx, vault)
}

// FinishRotation changes the key of a vault that still owes it, for a user who asks for it: after a removal without its
// rotation (05 RV-7) or a rotation of the own account that has not reached the vault (03 AN-2). Unlike SettleVault and
// AnchorOwed, which every sync runs, it works in a vault whose item changes do not validate; the engine may ask then
// (sync.Config.ConfirmBroken). It reports whether it changed the key; ErrRotationOutstanding if only another account can.
func (s *Session) FinishRotation(ctx context.Context, vault logs.ID) (bool, error) {
	if err := s.Writable(); err != nil {
		return false, err
	}
	done, err := s.Eng.CompleteVaultRotation(ctx, s.D, vault)
	if errors.Is(err, logs.ErrAnchorPending) {
		return s.finishAnchor(ctx, vault, err)
	}
	if err != nil {
		return false, err
	}
	if _, key := s.OwesAnchor(vault); key {
		err := s.rotateOnce(ctx, vault)
		return err == nil, err
	}
	if pending, _ := s.Eng.OwesRotation(vault); pending {
		return false, ErrRotationOutstanding
	}
	return done, nil
}

// finishAnchor is FinishRotation for a vault whose log waits for the anchor of the own account (03 AN-1): after a restart
// it cannot be read before the rotation that anchors it. pending is returned if this account cannot anchor it.
func (s *Session) finishAnchor(ctx context.Context, vault logs.ID, pending error) (bool, error) {
	if s.waitsForRelease(ctx, vault) {
		return false, ErrWaitsForRelease
	}
	if s.rotatedByIdentity(ctx, vault) {
		return false, pending // the own anchor is there; it waits for another admin
	}
	if err := s.rotateOnce(ctx, vault); err != nil {
		return false, err
	}
	if !s.rotatedByIdentity(ctx, vault) {
		return false, pending
	}
	return true, nil
}

// CloseVault writes the closing head of a vault (HD-10) if one is owed (owesClosing). After a lost race it syncs the
// vault and tries once more; the head that won may already close it.
func (s *Session) CloseVault(ctx context.Context, vault logs.ID) error {
	if !s.owesClosing(vault) {
		return nil
	}
	err := s.writeEmptyHead(ctx, vault)
	if !errors.Is(err, sync.ErrConflict) {
		return err
	}
	if err := s.SyncVault(ctx, vault); err != nil {
		return err
	}
	if !s.owesClosing(vault) {
		return nil
	}
	return s.writeEmptyHead(ctx, vault)
}

// owesClosing reports whether the account writes a shared or secrets vault whose accepted head lies before the last
// entry that took rights away or rotated the vault (logs.VaultLog.ClosingPosition). A vault without a head owes one as
// well: an account that lost the right to write could otherwise still sign the first one. The personal vault has a
// single author, whose own rotation the re-anchoring follows (AN-2).
func (s *Session) owesClosing(vault logs.ID) bool {
	if vault == s.Personal() {
		return false
	}
	if !s.writes(vault) {
		return false
	}
	snap, _ := s.Eng.VaultState(vault).Snapshot() // the zero position without a head
	return snap.Head.VaultLog.Seq < s.Eng.VaultLog(vault).ClosingPosition()
}

// RevokeFrom removes principals from a vault and rotates it (sync.Engine.Revoke). The entries name the end of the head
// chain (04 HD-12), so no closing head follows them (HD-10).
func (s *Session) RevokeFrom(ctx context.Context, vault logs.ID, principals []logs.ID) ([]items.ID, error) {
	return s.Eng.Revoke(ctx, s.D, vault, principals)
}

// ReleaseVault releases the accounts shown to the admin (sync.Engine.ReleaseVault, 03 AN-4) and syncs the vault. The
// release names the last head shown (04 HD-12), so no head that the server adds for an earlier position is accepted. An
// error with logs.ErrAnchorPending means that the release is appended and the vault waits for another account.
func (s *Session) ReleaseVault(ctx context.Context, vault logs.ID, shown sync.VaultRelease) error {
	if _, err := s.Eng.ReleaseVault(ctx, s.D, vault, shown); err != nil {
		return err
	}
	err := s.SyncVault(ctx, vault)
	if errors.Is(err, logs.ErrAnchorPending) {
		// The log is released; only heads of another account that rotated still wait for its empty head (AN-1).
		s.Notice("the vault's newest items wait for another member who replaced their identity, until that member's next run")
		return nil
	}
	return err
}

// LoadKeyring loads the keyring (sync.Engine.LoadKeyring). A personal vault behind the rotate which a rotation of the
// account demands gets it first (05 RB-6): the device that rotated the account stopped before it uploaded the rotate
// and has not come back. Without it a freshly started device does not sync (the log waits for its anchor), and a
// running one would go on sealing under the key a removed device holds. Then the account's logs and vaults are
// re-anchored, as that device would have done. Only a writable device writes.
func (s *Session) LoadKeyring(ctx context.Context) error {
	_, err := s.Eng.LoadKeyring(ctx, s.D)
	if !s.personalOwed(err) || s.Writable() != nil {
		return err
	}
	done, cerr := s.Eng.CompleteVaultRotation(ctx, s.D, s.Personal())
	if cerr != nil {
		cerr = fmt.Errorf("%w: %w", sync.ErrRotationPending, cerr)
		if err != nil {
			return cerr
		}
		s.Notice("personal vault: " + s.Describe(cerr)) // it stays readable; the engine writes nothing new into it
		return nil
	}
	if _, err := s.Eng.LoadKeyring(ctx, s.D); err != nil {
		return err
	}
	if !done {
		return nil // another device of the account appended it at the same moment and re-anchors
	}
	s.Notice("the personal vault's part of a rotation by another device is completed")
	return s.Reanchor(ctx)
}

// personalOwed reports whether the personal vault needs the rotate of RB-6, by the outcome of its sync: it waits for
// an anchor, or its validated copy lies behind the account's personal epoch.
func (s *Session) personalOwed(err error) bool {
	if err != nil {
		return errors.Is(err, logs.ErrAnchorPending)
	}
	pending, _ := s.Eng.OwesRotation(s.Personal())
	return pending
}
