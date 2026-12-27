package vaultapp

import (
	"context"
	"errors"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// Releasing an org log in the app (03 AN-4, 05 RV-2b, OI-272), the CLI's `symbolon org release`: a log whose entries
// wait for the anchor of an account that is no longer owner or admin is stuck for every member. The admin view lists
// it from the served log as the release replays it (sync.Release) with the waiting entries; the UI asks with the
// CLI's question, and ReleaseOrg signs the release only on the position the view showed.

// WaitingEntryView is an entry of an org log that waits for an anchor its account cannot append.
type WaitingEntryView struct {
	Seq     uint64 `json:"seq"`
	Type    string `json:"type"`
	Account string `json:"account"`
}

// ReleaseResult is the outcome of a release.
type ReleaseResult struct {
	// Released names the accounts the release accepted.
	Released []string `json:"released"`
	// StillWaiting is true when the log waits for the anchor of an owner or admin that can append it (AN-1).
	StillWaiting bool `json:"stillWaiting"`
}

// syncAdminOrg syncs an org log; a log that waits for an anchor is replayed as a release would see it (its usable
// head names the roles, the release the waiting entries).
func (s *session) syncAdminOrg(ctx context.Context, id logs.ID) (*logs.OrgLog, *sync.Release, error) {
	o, err := s.eng.SyncOrg(ctx, id)
	s.noteFault(ctx, id, err)
	if !errors.Is(err, logs.ErrAnchorPending) {
		return o, nil, err
	}
	r, err := s.eng.Releasable(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	return r.Log, &r, nil
}

// waitingView lists the waiting entries of an org and records them (release accepts nothing else).
func (s *session) waitingView(o adminOrg) []WaitingEntryView {
	out := []WaitingEntryView{}
	if o.waiting == nil {
		delete(s.released, o.id)
		return out
	}
	s.released[o.id] = *o.waiting
	for _, w := range o.waiting.Objects {
		out = append(out, WaitingEntryView{Seq: w.Seq, Type: w.Type, Account: s.personName(w.Account)})
	}
	return out
}

// release releases the accounts the admin view showed for an org, and nothing else.
func (s *session) release(ctx context.Context, orgID string) (ReleaseResult, error) {
	if err := s.writable(); err != nil {
		return ReleaseResult{}, err
	}
	id, ok := parseID(orgID)
	if !ok {
		return ReleaseResult{}, CodeNotFound
	}
	shown, ok := s.released[id]
	if !ok {
		return ReleaseResult{}, CodeNotFound // nothing shown to release
	}
	ids, err := s.eng.ReleaseOrg(ctx, s.d, id, shown)
	if errors.Is(err, sync.ErrConflict) {
		return ReleaseResult{}, CodeInvalid // the log changed since it was shown
	}
	pending := errors.Is(err, logs.ErrAnchorPending)
	if pending {
		err = nil // released; the log still waits for an owner or admin that can anchor (AN-1)
	}
	if err != nil {
		return ReleaseResult{}, err
	}
	delete(s.released, id)
	out := ReleaseResult{Released: []string{}, StillWaiting: pending}
	for _, a := range ids {
		out.Released = append(out.Released, s.personName(a))
	}
	return out, nil
}

// ReleaseOrg releases the accounts whose entries the admin view of the org showed as waiting (AN-4); "invalid" when
// the log changed since (show it again) or the account may not release.
func (b *Bindings) ReleaseOrg(orgID string) (ReleaseResult, error) {
	return on(b, func(ctx context.Context, s *session) (ReleaseResult, error) { return s.release(ctx, orgID) })
}

// VaultReleaseView is what the release of a waiting vault accepts (03 AN-4, 04 HD-3, `symbolon vault release`).
type VaultReleaseView struct {
	// Accounts names whose changes wait, for the question.
	Accounts []string `json:"accounts"`
	// Entries are changes to who holds the vault, Changes those to its items.
	Entries []WaitingEntryView `json:"entries"`
	Changes []WaitingChange    `json:"changes"`
	// New is the number of the changes to items that this device sees for the first time.
	New uint64 `json:"new"`
	// Allowed: the own account administers the vault and this device may write.
	Allowed bool `json:"allowed"`
}

// alertVaultWaits: the vault stands still until an admin releases it (GetVaultRelease, ReleaseVault).
const alertVaultWaits = "vault-waits"

func waitsID(vault logs.ID) string { return "waits:" + vault.String() }

// waitsAlert is the notification of a waiting vault.
func (s *session) waitsAlert(vault logs.ID) SecurityAlert {
	name := s.anchorName(vault)
	if name == nil {
		name = ptr(shortID(vault)) // shared and never synced: its name is not known
	}
	return SecurityAlert{ID: waitsID(vault), Kind: alertVaultWaits, Severity: severityWarning, Vault: name}
}

// waitingVault returns the vault of a notification waitsAlert.
func (s *session) waitingVault(alertID string) (logs.ID, error) {
	for _, f := range s.alerts.settle {
		if waitsID(f.vault) == alertID && errors.Is(f.err, devicelayer.ErrWaitsForRelease) {
			return f.vault, nil
		}
	}
	return logs.ID{}, CodeNotFound
}

// vaultRelease shows what a release accepts and records it (releaseVault accepts nothing else).
func (s *session) vaultRelease(ctx context.Context, alertID string) (VaultReleaseView, error) {
	v, err := s.waitingVault(alertID)
	if err != nil {
		return VaultReleaseView{}, err
	}
	r, err := s.eng.ReleasableVault(ctx, v)
	if err != nil {
		return VaultReleaseView{}, err
	}
	s.vaultReleases[v] = r
	role, _ := r.Log.RoleAt(s.d.Log().Account(), r.Log.Head())
	out := VaultReleaseView{Accounts: []string{}, Entries: []WaitingEntryView{}, Changes: []WaitingChange{}, New: r.New,
		Allowed: role == logs.RoleAdmin && s.writable() == nil}
	for _, id := range r.Accounts() {
		out.Accounts = append(out.Accounts, s.personName(id))
	}
	for _, o := range r.Objects {
		out.Entries = append(out.Entries, WaitingEntryView{Seq: o.Seq, Type: o.Type, Account: s.personName(o.Account)})
	}
	for _, h := range r.Heads {
		out.Changes = append(out.Changes, WaitingChange{Seq: h.Seq, Account: s.personName(h.Account)})
	}
	return out, nil
}

// releaseVault releases what vaultRelease showed last (05 RV-2b).
func (s *session) releaseVault(ctx context.Context, alertID string) error {
	v, _ := s.waitingVault(alertID)
	shown, ok := s.vaultReleases[v] // nothing was shown of a vault that does not wait
	if !ok {
		return CodeNotFound
	}
	delete(s.vaultReleases, v)
	err := s.layer().ReleaseVault(ctx, v, shown)
	if errors.Is(err, sync.ErrConflict) {
		return CodeChanged
	}
	return err
}

// GetVaultRelease shows what the release of the vault of a notification "vault-waits" accepts; ReleaseVault accepts exactly
// that.
func (b *Bindings) GetVaultRelease(alertID string) (VaultReleaseView, error) {
	return on(b, func(ctx context.Context, s *session) (VaultReleaseView, error) { return s.vaultRelease(ctx, alertID) })
}

// ReleaseVault releases the accounts that GetVaultRelease showed. "changed" if something came after that.
func (b *Bindings) ReleaseVault(alertID string) error {
	return follow(b, func(ctx context.Context, s *session) error { return s.releaseVault(ctx, alertID) })
}
