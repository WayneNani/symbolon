// Package devicelayer is the account maintenance shared by the CLI and the desktop and Android apps (OI-73): the
// journal of a rotation (05 §18 RB-4), uploading a rotation with the server-side revocation of the removed
// authorities (05 RV-5, OI-140), completing a pending rotation (AL-5), the re-anchoring after the own rotation (03
// AN-2) and of org logs and vaults that wait for it (RV-2a), the sharing follow-ups (05 SH-9), the org pins of a
// device that joined without a handover (PN-4), the choice of the account log to restore from (FR-2, 07 CS-13), the
// check that an approval signs exactly the proposal the user saw (13 QU-4), writing items (04 SY-3), the records of the
// clients (04 IT-15), sealing local files (07 CS-2), presenting an IdP login (24 IP-9) and the offline copy of the apps
// (07 CS-18). The callers keep their device records, data directories and messages; they hand this package their engine,
// device and a few functions (Session).
package devicelayer

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Vault is a vault to re-anchor, with its name for error messages.
type Vault struct {
	ID   logs.ID
	Name string
	// Unsynced: the last sync of the vault failed. Reanchor tries it as well, but a failure does not stop it.
	Unsynced bool
}

// Org is an org log to re-anchor or pin, with its local name and the genesis hash its record keeps (PN-4; nil for a
// record written before records carried it).
type Org struct {
	ID      logs.ID
	Name    string
	Genesis *logs.Hash
}

// Conn is the server connection of a device: the transport of the engine and the server-side revocation.
type Conn interface {
	sync.Transport
	sync.RevocationTransport
}

// Session is an opened device as the maintenance needs it.
type Session struct {
	Eng *sync.Engine
	D   *account.Device
	// Conn revokes removed authorities at the server and serves the raw org logs that ResumeOrgAnchors inspects.
	Conn Conn
	// Files is the data directory that keeps the journal.
	Files sync.Store
	// Seal seals an encoded account.Saved under KEK_dev for the journal (07 CS-12), as the device record.
	Seal func(saved []byte) []byte
	// Save writes the device record with D.Saved().
	Save func() error
	// Writable refuses writes on an unconfirmed or forked device (UC-2, FR-4).
	Writable func() error
	// Notice reports a step that is done or pending; it does not fail the operation.
	Notice func(string)
	// Describe renders an error in a notice.
	Describe func(error) string
	// Sleep waits between the attempts of a write (Write) and returns the error of a cancelled ctx.
	Sleep func(ctx context.Context, d time.Duration) error
	// Vaults returns the secrets vaults of the directory and the vaults shared with the account, in this order.
	Vaults func() ([]Vault, error)
	// Orgs returns the org logs the account recorded (org records of the personal vault).
	Orgs func() ([]Org, error)
}

// Personal returns the personal vault.
func (s *Session) Personal() logs.ID {
	pv, _ := s.D.Log().PersonalVault()
	return pv
}

// publish stores an account operation's output and records the new device state.
func (s *Session) publish(ctx context.Context, out *account.Output) error {
	if err := s.Eng.Publish(ctx, out); err != nil {
		return err
	}
	return s.Save()
}

// RotateUpload uploads the output of a rotation with a journal and revokes the removed authorities at the server
// right after the upload, before any re-anchoring (05 RV-5): they are staged in the client state before the upload,
// so that every later run retries a revocation that this one does not complete (ResumeRevocations). A server that cannot
// store what follows in the vaults gets nothing: ErrNotStarted, and the device is back in the state before the rotation.
func (s *Session) RotateUpload(ctx context.Context, out *account.Output, removed ...logs.ID) error {
	if err := s.canReanchor(ctx); err != nil {
		return errors.Join(err, s.D.Discard())
	}
	return s.rotateUpload(ctx, out, removed...)
}

// rotateUpload is RotateUpload without the question to the server.
func (s *Session) rotateUpload(ctx context.Context, out *account.Output, removed ...logs.ID) error {
	if err := s.Eng.StageRevocations(removed); err != nil {
		return err
	}
	if err := s.WriteJournal(out); err != nil {
		return err
	}
	if err := s.publish(ctx, out); err != nil {
		return err
	}
	if err := s.ClearJournal(); err != nil {
		return err
	}
	_, err := s.Eng.RevokeRemoved(ctx, s.Conn)
	return err
}

// ErrNotStarted: a rotation of the account was not begun, because the server cannot store the rotations of the vaults that
// follow it (04 HD-12), or could not be asked. Nothing was uploaded.
var ErrNotStarted = errors.New("nothing was changed")

// canReanchor asks before the identity changes whether the vaults that the account administers can follow (AN-2). At a
// server from before 04 SY-10 they would wait for their anchor (AN-1), and none of their members could use them.
func (s *Session) canReanchor(ctx context.Context) error {
	vaults, err := s.Vaults()
	if err == nil && slices.ContainsFunc(vaults, func(v Vault) bool { return s.mayAdminister(v.ID) }) {
		err = s.Eng.CheckServer(ctx)
	}
	if err != nil {
		return fmt.Errorf("%w: %w", ErrNotStarted, err)
	}
	return nil
}

// mayAdminister reports whether the account is admin of a vault, or whether this device does not know that yet.
func (s *Session) mayAdminister(vault logs.ID) bool {
	l := s.Eng.VaultLog(vault)
	if l.Len() == 0 {
		return true
	}
	r, _ := l.RoleAt(s.D.Log().Account(), l.Head())
	return r == logs.RoleAdmin
}

// ResolveUpload uploads a fork resolution this device wrote with a recovery code (05 §5 step 4, OI-66) like
// RotateUpload: the authorities it removes are staged for the server-side revocation, the journal is written, the
// engine publishes the resolution and records the switch when the device left its own branch
// (sync.Engine.PublishResolution), the device record is saved, and the removed authorities are revoked. The caller
// syncs the vaults and re-anchors afterwards (03 FR-9, AN-2); a forked device cannot ask before which vaults it has.
func (s *Session) ResolveUpload(ctx context.Context, r sync.Resolution, out *account.Output, removed ...logs.ID) error {
	if err := s.Eng.StageRevocations(removed); err != nil {
		return err
	}
	if err := s.WriteJournal(out); err != nil {
		return err
	}
	if err := s.Eng.PublishResolution(ctx, r, out); err != nil {
		return err
	}
	if err := s.Save(); err != nil {
		return err
	}
	if err := s.ClearJournal(); err != nil {
		return err
	}
	_, err := s.Eng.RevokeRemoved(ctx, s.Conn)
	return err
}

// RotatePublish uploads a rotation (RotateUpload) and re-anchors (AN-2).
func (s *Session) RotatePublish(ctx context.Context, out *account.Output, removed ...logs.ID) error {
	if err := s.RotateUpload(ctx, out, removed...); err != nil {
		return err
	}
	return s.Reanchor(ctx)
}

// CompleteRotation completes a rotation that removals left pending (AL-5), for example after an upload broke off
// between the remove-authority entries and the rotate. Only a writable device does it. It does not ask first whether the
// vaults can follow (RotateUpload): the removal is on the server, and the vaults are not loaded yet.
func (s *Session) CompleteRotation(ctx context.Context) error {
	if !s.D.Log().PendingRotation() {
		return nil
	}
	if s.Writable() != nil {
		return nil
	}
	out, err := s.D.Rotate(logs.ReasonRemoval, s.Eng.VaultLog(s.Personal()))
	if err != nil {
		return err
	}
	s.Notice("a pending rotation is completed")
	if err := s.rotateUpload(ctx, out); err != nil {
		return err
	}
	if err := s.Reanchor(ctx); err != nil {
		return err
	}
	return s.LoadKeyring(ctx) // the TK of the personal vault's new epoch, for the writes of this run
}

// ResumeRevocations performs the server-side revocations of removed authorities that an earlier run left pending
// (05 RV-5), decided by the account log just synced. A revocation that fails is kept for the next run and reported.
func (s *Session) ResumeRevocations(ctx context.Context) {
	if len(s.Eng.Revocations()) == 0 {
		return
	}
	n, err := s.Eng.RevokeRemoved(ctx, s.Conn)
	if n > 0 {
		s.Notice(fmt.Sprintf("revoked %d removed authority(ies) at the server (sessions ended)", n))
	}
	if err != nil {
		s.Notice("server-side revocation pending: " + s.Describe(err))
	}
}

// emptyHead writes a head without item changes by the current identity (HD-8), which anchors the heads written
// with a superseded identity (AN-1). A vault without heads needs none, nor does one the account only reads (AN-2:
// only where it holds write). Before, it compares the head chain with the position validated before the rotation (05
// §6 step 5, 03 AN-2): a head of a superseded identity of the own account after it may be a forgery by the removed
// authority and is not anchored (logs.ErrStaleIdentity, staleErr).
func (s *Session) emptyHead(ctx context.Context, vault logs.ID) error {
	if err := s.Eng.StaleHeads(ctx, vault); err != nil {
		return staleErr(vault, err)
	}
	if _, ok := s.Eng.VaultState(vault).Head(); !ok {
		return nil
	}
	if !s.writes(vault) {
		return nil // a reader writes no head (HD-3); its earlier heads wait for a release (03 AN-4, OI-297)
	}
	return s.appendEmptyHead(ctx, vault)
}

// writeEmptyHead writes a head without item changes, also as the first head of a vault (HD-1), after the AN-2 check of
// the head chain (as emptyHead).
func (s *Session) writeEmptyHead(ctx context.Context, vault logs.ID) error {
	if err := s.Eng.StaleHeads(ctx, vault); err != nil {
		return staleErr(vault, err)
	}
	return s.appendEmptyHead(ctx, vault)
}

func (s *Session) appendEmptyHead(ctx context.Context, vault logs.ID) error {
	step, err := s.Eng.NextHead(vault, s.D.Identity(), nil)
	if err != nil {
		return err
	}
	_, err = s.Eng.WriteHead(ctx, vault, step, nil)
	return err
}

// writes reports whether the account holds write or admin at the usable head of its copy of the vault log (HD-3).
func (s *Session) writes(vault logs.ID) bool {
	l := s.Eng.VaultLog(vault)
	r, _ := l.RoleAt(s.D.Log().Account(), l.Head())
	return r == logs.RoleWrite || r == logs.RoleAdmin
}

// MergeHandover merges the handover a new device received in its pairing envelope (05 §3 step 7, 07 §5) before any
// vault is synced: the account log, the identity and the keyring first (merging validates heads and opens their
// blobs, HO-1), then the handover, which merges the org pins before it reaches the handed-over logs (HO-3). A vault
// sync before the merge would validate org-owned vaults without their org pins and fail (PN-4, VL-7). It returns the
// accounts, orgs and machines for which the handover holds another key than this device (HO-2, HO-3): the caller shows
// them.
func (s *Session) MergeHandover(ctx context.Context, handover []byte) ([]logs.ID, error) {
	if _, err := s.Eng.SyncAccount(ctx); err != nil {
		return nil, err
	}
	if err := s.Eng.LoadIdentity(ctx, s.D); err != nil {
		return nil, err
	}
	if _, err := s.Eng.LoadKeyring(ctx, s.D); err != nil {
		return nil, err
	}
	return s.Eng.MergeHandover(ctx, handover)
}

// SyncVault loads the keys of a vault from the keyring (TK-2) and syncs it (SY-4).
func (s *Session) SyncVault(ctx context.Context, vault logs.ID) error {
	if _, err := s.Eng.LoadVaultKeys(ctx, s.D, vault); err != nil {
		return err
	}
	_, err := s.Eng.SyncVault(ctx, vault)
	return err
}

// Reanchor runs AN-2 right after this device rotated the account: an empty head in the personal vault, an anchor
// in every org log the account administers, then an anchor plus empty head in every secrets and shared vault. The
// org logs come first: the entries of an org-owned vault reference positions of its org log (VL-7), which wait for
// the org anchor (AN-1); a vault re-anchored before its org would not validate, also when a later run resumes an
// interrupted re-anchoring (RV-2a). A personal vault whose head chain holds heads of the superseded identity after
// the position validated before (logs.ErrStaleIdentity) is not anchored: that is shown, and the other logs are
// re-anchored (05 §6 step 5: stop for that log); a later write of a device that adopted the rotation anchors it. A vault
// whose last sync failed is tried and reported, so that it cannot keep the others from their anchors. A failure in any
// other vault, also a no to the question about its damaged changes (04 HD-12), does not either: the others follow, and the
// errors are returned together. Only the end of ctx (a lock) ends the row.
func (s *Session) Reanchor(ctx context.Context) error {
	switch err := s.emptyHead(ctx, s.Personal()); {
	case errors.Is(err, logs.ErrStaleIdentity):
		s.Notice("personal vault: " + s.Describe(err))
	case err != nil:
		return err
	}
	orgs, err := s.Orgs()
	if err != nil {
		return err
	}
	for _, o := range orgs {
		// An org log with own entries signed by the superseded identity waits for this anchor (AN-1); a member
		// that is no admin cannot anchor and is skipped (AnchorOrg validates the signer, SR-4), as is an org that
		// the server no longer serves to the account (removed from it, RV-3).
		err := s.Eng.AnchorOrg(ctx, s.D, o.ID)
		if errors.Is(err, logs.ErrUnauthorised) {
			continue
		}
		if OrgRefused(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("org %s: %w", o.Name, err)
		}
	}
	vaults, err := s.Vaults()
	if err != nil {
		return err
	}
	var failed []error
	for _, v := range vaults {
		if err := ctx.Err(); err != nil {
			failed = append(failed, err)
			break
		}
		err := s.ReanchorVault(ctx, v.ID)
		if errors.Is(err, ErrWaitsForRelease) {
			// The own anchor is on the server; only a release by a vault admin is left (03 AN-4, OI-297).
			s.Notice(fmt.Sprintf("vault %s: %s", v.Name, s.Describe(err)))
			continue
		}
		if err != nil && v.Unsynced {
			// The later syncs complete it (RefreshShared, AnchorOwed); until then OwesAnchor reports it.
			s.Notice(fmt.Sprintf("vault %s: not re-anchored yet: %s", v.Name, s.Describe(err)))
			continue
		}
		if err != nil {
			failed = append(failed, fmt.Errorf("vault %s: %w", v.Name, err))
		}
	}
	return errors.Join(failed...)
}

// OrgRefused reports whether the server refused an org log to the account: it is no longer a member (RV-3), or only
// invited again (SH-3).
func OrgRefused(err error) bool {
	return errors.Is(err, sync.ErrForbidden) || errors.Is(err, sync.ErrNotFound) || errors.Is(err, sync.ErrInvited)
}

// ReanchorVault re-anchors one vault after the own rotation (03 AN-2, 05 §6 step 5): in a vault the account
// administers a vault rotation by the new identity (new TK, envelopes to every other principal; it anchors the log),
// then an empty head (HD-8); in a vault where the account only writes, the empty head. core/sync checks before the
// rotation that no entry or head signed with a superseded identity appeared after the positions validated before
// the rotation (logs.ErrStaleIdentity, OI-37): such objects may be forgeries by the removed authority.
//
// One vault rotation per identity is enough: a log that already holds a rotate by the current identity (an earlier,
// interrupted run) is not rotated again. A vault whose log or heads, after the own anchor, still wait for accounts
// that cannot anchor them gets no further step and is reported with ErrWaitsForRelease (03 AN-4, OI-297): the empty
// head follows once a vault admin released them (AnchorOwed).
func (s *Session) ReanchorVault(ctx context.Context, vault logs.ID) error {
	if err := s.rotateOnce(ctx, vault); err != nil {
		return staleErr(vault, err)
	}
	pending := s.SyncVault(ctx, vault)
	if pending != nil {
		if !errors.Is(pending, logs.ErrAnchorPending) {
			// Without a new rotate the sync validates the log (SR-3 refuses an entry of a superseded identity after
			// the own rotate), so a stale object is explained as at the rotation.
			return staleErr(vault, pending)
		}
		if s.waitsForRelease(ctx, vault) {
			return ErrWaitsForRelease
		}
	}
	err := s.emptyHead(ctx, vault)
	if errors.Is(err, sync.ErrConflict) {
		return cmp.Or(pending, err) // the log names a head that waits for another member's anchor (HD-12): no lost race
	}
	return err
}

// rotateOnce rotates a vault the account administers unless the served log holds a rotate by the current identity
// already. RotateVault reports a log that waits for other accounts after the upload with logs.ErrAnchorPending; then
// the rotate is on the server and the re-anchoring goes on.
func (s *Session) rotateOnce(ctx context.Context, vault logs.ID) error {
	if s.rotatedByIdentity(ctx, vault) {
		return nil
	}
	err := s.Eng.RotateVault(ctx, s.D, vault)
	if errors.Is(err, logs.ErrUnauthorised) {
		return nil // not an admin: the log needs no anchor from this account
	}
	if errors.Is(err, logs.ErrAnchorPending) && s.rotatedByIdentity(ctx, vault) {
		return nil
	}
	return err
}

// rotatedByIdentity reports whether the served vault log holds a rotate of this vault with a valid signature of the
// device's current identity: only this account wrote it, after its rotation. A log that cannot be read counts as not
// rotated. The rest of the log is validated by the sync after it (SR-3 refuses an entry of a superseded identity
// after the rotate).
func (s *Session) rotatedByIdentity(ctx context.Context, vault logs.ID) bool {
	id := logs.LogID{Kind: logs.KindVault, ID: vault}
	entries := s.servedEntries(ctx, id)
	identity := s.D.Log().Epoch().Identity
	signed := func(en *logs.Entry) func(logs.SignerSig) bool {
		return func(sig logs.SignerSig) bool {
			return crypto.Verify(identity, logs.SignatureLabel(logs.KindVault), en.Core(), sig.Sig.S) == nil
		}
	}
	for _, en := range entries {
		if en.Type == logs.TypeRotate && en.Log == id && slices.ContainsFunc(en.Sigs, signed(en)) {
			return true
		}
	}
	return false
}

// waitsForRelease reports whether a vault waits for accounts that cannot anchor it (03 AN-4).
func (s *Session) waitsForRelease(ctx context.Context, vault logs.ID) bool {
	r, _ := s.Eng.ReleasableVault(ctx, vault) // nothing to release when the log cannot be read
	return len(r.Accounts()) > 0
}

// staleErr explains logs.ErrStaleIdentity from a re-anchoring; other errors pass unchanged.
func staleErr(vault logs.ID, err error) error {
	if !errors.Is(err, logs.ErrStaleIdentity) {
		return err
	}
	return fmt.Errorf("vault %s: objects signed with the superseded identity appeared after the position validated "+
		"before the rotation; the vault is not re-anchored (possible forgery by the removed authority, 03 AN-2): %w",
		vault.String()[:8], err)
}
