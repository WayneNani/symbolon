package vaultapp

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/WayneNani/symbolon/core/items"
)

// Bindings is the only object the desktop app binds to the webview (konzept 9.3: narrow bindings). Wails binds
// every exported method, so this type has exactly the methods of VaultBackend (ui/src/backend/types.ts) plus the
// setup and sync calls, and nothing else; testdata/bindings.golden pins the list and the JSON shapes. Every
// method counts as user activity (idle lock) and returns errors only as a Code. No method returns all secrets:
// a concealed value leaves only through RevealField or the clipboard, one field at a time.
type Bindings struct {
	app *App
}

// NewBindings returns the bindings of an App.
func NewBindings(a *App) *Bindings { return &Bindings{app: a} }

// readyWait bounds how long a binding waits for the host's IPC filter (Config.Ready); tests shorten it.
var readyWait = 30 * time.Second

// ready waits until the host installed the IPC filter of its webview (spec/26 WV-3, OI-78): CodeUnavailable after
// readyWait. Every binding passes it before it does or returns anything.
func (b *Bindings) ready() error {
	if b.app.cfg.Ready == nil {
		return nil
	}
	select {
	case <-b.app.cfg.Ready:
		return nil
	case <-time.After(readyWait):
		return CodeUnavailable
	}
}

// run waits for the IPC filter (ready), counts the call as activity, runs fn and maps its error to a Code.
func run[T any](b *Bindings, fn func(ctx context.Context) (T, error)) (T, error) {
	if err := b.ready(); err != nil {
		var zero T
		return zero, err
	}
	b.app.touch()
	v, err := fn(context.Background())
	if err != nil {
		var zero T
		return zero, codeOf(err)
	}
	return v, nil
}

// do is run for methods without a result.
func do(b *Bindings, fn func(ctx context.Context) error) error {
	_, err := run(b, func(ctx context.Context) (struct{}, error) { return struct{}{}, fn(ctx) })
	return err
}

// on runs fn on the unlocked session.
func on[T any](b *Bindings, fn func(ctx context.Context, s *session) (T, error)) (T, error) {
	return run(b, func(ctx context.Context) (T, error) {
		return online(b.app, ctx, fn)
	})
}

// GetAppInfo reports the platform and the unlock method (the key store's prompt: "touch-id" on macOS; "polkit" names
// the Linux system prompt in the UI's catalogue).
func (b *Bindings) GetAppInfo() (AppInfo, error) {
	return run(b, func(context.Context) (AppInfo, error) {
		method := "polkit"
		if b.app.cfg.Platform == "mac" {
			method = "touch-id"
		}
		return AppInfo{Platform: b.app.cfg.Platform, UnlockMethod: method}, nil
	})
}

// GetLockState returns "locked" or "unlocked".
func (b *Bindings) GetLockState() (string, error) {
	return run(b, func(context.Context) (string, error) { return b.app.LockState(), nil })
}

// Unlock unlocks with the key store's prompt (07 KS-2).
func (b *Bindings) Unlock() error { return do(b, b.app.Unlock) }

// GetSecurityKey reports whether security keys can be used and whether this device has one enrolled (07 KS-9).
func (b *Bindings) GetSecurityKey() (SecurityKeyUnlock, error) {
	return run(b, func(context.Context) (SecurityKeyUnlock, error) { return b.app.SecurityKeyStatus() })
}

// UnlockWithSecurityKey unlocks with the enrolled security key (07 KS-10); pin is empty until the key asks for it
// (CodePINRequired). The PIN is not stored (05 SK-6).
func (b *Bindings) UnlockWithSecurityKey(pin string) error {
	return do(b, func(ctx context.Context) error { return b.app.UnlockWithSecurityKey(ctx, pin) })
}

// EnrollSecurityKey adds the one connected security key as a way to unlock this device (07 KS-9, KS-14c).
func (b *Bindings) EnrollSecurityKey(pin string) error {
	return do(b, func(ctx context.Context) error { return b.app.EnrollSecurityKey(ctx, pin) })
}

// RemoveSecurityKey removes one key (its id from getSecurityKey) from this device (07 KS-11, KS-14b).
func (b *Bindings) RemoveSecurityKey(id string) error {
	return do(b, func(context.Context) error { return b.app.RemoveSecurityKey(id) })
}

// RemoveKeyStoreCopy deletes the key store's copy of the platform secret after one of the device's keys opened it
// (touch, and the PIN as for UnlockWithSecurityKey); afterwards only the security keys open this device (07 KS-11,
// KS-14d).
func (b *Bindings) RemoveKeyStoreCopy(pin string) error {
	return do(b, func(ctx context.Context) error { return b.app.RemoveKeyStoreCopy(ctx, pin) })
}

// Lock locks now.
func (b *Bindings) Lock() error {
	return do(b, func(context.Context) error { b.app.Lock(); return nil })
}

// GetSetup reports whether this installation holds a device.
func (b *Bindings) GetSetup() (Setup, error) {
	return run(b, func(context.Context) (Setup, error) { return b.app.Setup() })
}

// StartPairing starts pairing this installation as a new device and returns the code to type on another device.
func (b *Bindings) StartPairing(req PairingRequest) (PairingCode, error) {
	return run(b, func(ctx context.Context) (PairingCode, error) { return b.app.StartPairing(ctx, req) })
}

// AwaitPairing waits for the other device and unlocks the new device.
func (b *Bindings) AwaitPairing() error { return do(b, b.app.AwaitPairing) }

// CancelPairing stops a pairing.
func (b *Bindings) CancelPairing() error { return do(b, b.app.CancelPairing) }

// GetSyncStatus reports the last sync.
func (b *Bindings) GetSyncStatus() (SyncStatus, error) {
	return run(b, func(context.Context) (SyncStatus, error) { return b.app.SyncStatus() })
}

// SyncNow syncs now.
func (b *Bindings) SyncNow() (SyncStatus, error) { return run(b, b.app.Sync) }

// GetOverview counts vaults, favourites, trash and problems.
func (b *Bindings) GetOverview() (Overview, error) {
	return peeks(b, func(s *session) (Overview, error) { return s.overview(), nil })
}

// ListItems lists the live items of a query (no concealed values).
func (b *Bindings) ListItems(q ListQuery) ([]ItemSummary, error) {
	return peeks(b, func(s *session) ([]ItemSummary, error) { return s.list(q) })
}

// GetItem returns one live item without concealed values.
func (b *Bindings) GetItem(itemID string) (ItemDetail, error) {
	return peeks(b, func(s *session) (ItemDetail, error) {
		e, err := s.item(itemID)
		if err != nil {
			return ItemDetail{}, err
		}
		s.touchRecent(e.key)
		return s.detail(e), nil
	})
}

// RevealField returns the value of one field, on an explicit user action.
func (b *Bindings) RevealField(itemID, fieldID string) (string, error) {
	return peeks(b, func(s *session) (string, error) {
		if err := b.app.allowSecret(); err != nil {
			return "", err
		}
		f, err := s.field(itemID, fieldID)
		return f.Value, err
	})
}

// CopyField writes one field value to the clipboard and clears it after the timeout.
func (b *Bindings) CopyField(itemID, fieldID string) (CopyResult, error) {
	return peeks(b, func(s *session) (CopyResult, error) {
		if err := b.app.allowSecret(); err != nil {
			return CopyResult{}, err
		}
		f, err := s.field(itemID, fieldID)
		if err != nil {
			return CopyResult{}, err
		}
		return b.copy(f.Value)
	})
}

func (b *Bindings) copy(v string) (CopyResult, error) {
	after, err := b.app.clip.copy(v)
	if err != nil {
		return CopyResult{}, CodeUnavailable
	}
	return CopyResult{ClearsAfterSeconds: int(after / time.Second)}, nil
}

// GetTotpCode returns the current TOTP code of an item (never its seed).
func (b *Bindings) GetTotpCode(itemID string) (TotpCode, error) {
	return peeks(b, func(s *session) (TotpCode, error) {
		return s.totp(itemID, b.app.cfg.Clock.Now())
	})
}

// CopyTotpCode copies the current TOTP code.
func (b *Bindings) CopyTotpCode(itemID string) (CopyResult, error) {
	return peeks(b, func(s *session) (CopyResult, error) {
		if err := b.app.allowSecret(); err != nil {
			return CopyResult{}, err
		}
		c, err := s.totp(itemID, b.app.cfg.Clock.Now())
		if err != nil {
			return CopyResult{}, err
		}
		return b.copy(c.Code)
	})
}

// OpenUrl opens URL urlIndex of an item in the system browser (http and https only, IT-8).
func (b *Bindings) OpenUrl(itemID string, urlIndex int) error { //nolint:revive // the name of the contract method
	return do(b, func(ctx context.Context) error {
		u, err := peek(b.app, func(s *session) (string, error) { return s.openURL(itemID, urlIndex) })
		if err != nil {
			return err
		}
		return b.app.cfg.Desktop.OpenURL(u)
	})
}

// SetFavorites marks or unmarks live items as favourites, on every device of the account (04 IT-17). CodeInvalid: there are as
// many as one can have.
func (b *Bindings) SetFavorites(itemIDs []string, favorite bool) error {
	_, err := on(b, func(ctx context.Context, s *session) (struct{}, error) {
		return struct{}{}, s.setFavorites(ctx, itemIDs, favorite)
	})
	return err
}

// GeneratePassword returns a random password of 20 characters.
func (b *Bindings) GeneratePassword() (string, error) {
	return run(b, func(context.Context) (string, error) { return generatePassword(20), nil })
}

// CreateItem creates an item in a writable vault and returns its id.
func (b *Bindings) CreateItem(vaultID string, draft ItemDraft) (string, error) {
	return on(b, func(ctx context.Context, s *session) (string, error) { return s.create(ctx, vaultID, draft) })
}

// SaveToPersonal writes a draft that a vault refused (CodeWriteLost) as a new item of the personal vault, on an explicit
// user action, and returns its id (05 RV-9). itemID is the item that the draft changes, or "" for a new one; its
// attachments are not copied. CodeNoCopies when the org of its vault forbids exports.
func (b *Bindings) SaveToPersonal(itemID string, draft ItemDraft) (string, error) {
	return on(b, func(ctx context.Context, s *session) (string, error) { return s.saveToPersonal(ctx, itemID, draft) })
}

// UpdateItem writes a new revision of a live item.
func (b *Bindings) UpdateItem(itemID string, draft ItemDraft) error {
	return b.write(func(ctx context.Context, s *session) error { return s.update(ctx, itemID, draft) })
}

func (b *Bindings) write(fn func(ctx context.Context, s *session) error) error {
	_, err := on(b, func(ctx context.Context, s *session) (struct{}, error) {
		if err := fn(ctx, s); err != nil {
			return struct{}{}, err
		}
		b.app.agentReloadLocked() // a changed, trashed or purged item changes the keys of the agent
		return struct{}{}, nil
	})
	return err
}

// AddAttachment asks for a file and attaches it; null when the user cancelled.
func (b *Bindings) AddAttachment(itemID string) (*AttachmentView, error) {
	return run(b, func(ctx context.Context) (*AttachmentView, error) { return b.app.addAttachment(ctx, itemID) })
}

// SaveAttachment asks where to save an attachment and writes it after every chunk verified; false when cancelled.
func (b *Bindings) SaveAttachment(itemID, attachmentID string) (bool, error) {
	return run(b, func(ctx context.Context) (bool, error) {
		return b.app.saveAttachment(ctx, func(_ context.Context, s *session) (savedRef, error) {
			e, ref, err := s.attachment(itemID, attachmentID)
			if err != nil {
				return savedRef{}, err
			}
			return savedRef{vault: e.vault, rev: e.rev, ref: ref}, nil
		})
	})
}

// RemoveAttachment writes a revision without an attachment.
func (b *Bindings) RemoveAttachment(itemID, attachmentID string) error {
	return b.write(func(ctx context.Context, s *session) error { return s.removeAttachment(ctx, itemID, attachmentID) })
}

// RemovePasskey writes a revision without the passkey for the website; the website and the history keep it (29, 04 HI-8).
func (b *Bindings) RemovePasskey(itemID string) error {
	return b.write(func(ctx context.Context, s *session) error { return s.removePasskey(ctx, itemID) })
}

// ListTrash lists the items in the trash, most recently trashed first.
func (b *Bindings) ListTrash() ([]TrashedItem, error) {
	return on(b, func(_ context.Context, s *session) ([]TrashedItem, error) {
		out := []TrashedItem{}
		for _, e := range s.sorted() {
			if !inTrash(e) {
				continue
			}
			at, purgeAt := time.Unix(int64(e.plain.Trashed), 0), "" //nolint:gosec // G115: a Unix time in seconds
			if due := e.plain.Trashed + items.TrashRetention; due > s.app.now() && e.plain.TrashExpired(due) {
				purgeAt = iso(time.Unix(int64(due), 0)) //nolint:gosec // G115: as above
			}
			out = append(out, TrashedItem{ID: itemID(e.key), VaultID: e.vault.String(), Type: typeOf(e.plain),
				Title: e.plain.Title, TrashedAt: iso(at), PurgeAt: purgeAt, Writable: s.vaultOf(e).writable})
		}
		slices.SortStableFunc(out, func(x, y TrashedItem) int { return cmp.Compare(y.TrashedAt, x.TrashedAt) })
		return out, nil
	})
}

// PlanTrash says what TrashItems would do, for the question before it.
func (b *Bindings) PlanTrash(itemIDs []string) (TrashPlan, error) {
	return on(b, func(_ context.Context, s *session) (TrashPlan, error) { return s.planTrash(itemIDs) })
}

// TrashItems moves live items to the trash and names those that had to stay. It fails only if nothing could go.
func (b *Bindings) TrashItems(itemIDs []string) (TrashResult, error) {
	return on(b, func(ctx context.Context, s *session) (TrashResult, error) {
		defer b.app.agentReloadLocked()
		return s.trash(ctx, itemIDs)
	})
}

// PlanTransfer says where items can be moved or copied, and for each vault who reads them there, who loses them and what
// stays (04 MV-8). It asks the server nothing.
func (b *Bindings) PlanTransfer(itemIDs []string, move bool) (TransferPlan, error) {
	return on(b, func(_ context.Context, s *session) (TransferPlan, error) { return s.planTransfer(itemIDs, move) })
}

// TransferItems runs one step of a plan (TransferTarget.Steps). shown is what the user agreed to (TransferTarget.Shown). What
// broke the step off is the Code of the result, except before its begin and after a lock.
func (b *Bindings) TransferItems(itemIDs []string, vaultID string, move bool, shown []string) (TransferResult, error) {
	return run(b, func(ctx context.Context) (TransferResult, error) {
		r, err := online(b.app, ctx, func(ctx context.Context, s *session) (TransferResult, error) {
			defer b.app.agentReloadLocked()
			return s.transfer(ctx, itemIDs, vaultID, move, shown)
		})
		if r.Items == nil {
			return r, err
		}
		if err != nil {
			r.Code = string(codeOf(err))
		}
		return r, nil
	})
}

// RestoreItem restores a trashed item.
func (b *Bindings) RestoreItem(itemID string) error {
	return b.write(func(ctx context.Context, s *session) error { return s.restoreTrashed(ctx, itemID) })
}

// PurgeItem deletes a trashed item for good.
func (b *Bindings) PurgeItem(itemID string) error {
	return b.write(func(ctx context.Context, s *session) error { return s.purge(ctx, itemID) })
}

// GetHistory returns the verified history of a live item.
func (b *Bindings) GetHistory(itemID string) (ItemHistory, error) {
	return on(b, func(ctx context.Context, s *session) (ItemHistory, error) { return s.history(ctx, itemID) })
}

// GetDiff returns the changes between two versions without secret values.
func (b *Bindings) GetDiff(itemID string, fromRev, toRev uint64) ([]DiffEntry, error) {
	return on(b, func(ctx context.Context, s *session) ([]DiffEntry, error) {
		return s.diff(ctx, itemID, fromRev, toRev)
	})
}

// RevealDiffValue returns the values of one secret change, on an explicit user action.
func (b *Bindings) RevealDiffValue(itemID string, fromRev, toRev uint64, entryID string) (DiffValues, error) {
	return on(b, func(ctx context.Context, s *session) (DiffValues, error) {
		if err := b.app.allowSecret(); err != nil {
			return DiffValues{}, err
		}
		return s.revealDiff(ctx, itemID, fromRev, toRev, entryID)
	})
}

// GetSecurityReport returns the security report (spec/10), with the breach check when it is switched on; the check
// asks the service without holding the app's lock (settings.go).
func (b *Bindings) GetSecurityReport() (SecurityReport, error) {
	return run(b, b.app.securityReport)
}

// ResolveAlert applies the user's decision to an alert of the notification area (alerts.go): "acknowledge" for an
// account change or a follow-up of this device, "accept" for the transparency alarm and conflicts (20 TL-7, after
// the UI showed the evidence). "not-found" for an alert that is gone or changed, "invalid" for a condition that ends
// only with its cause or another decision.
func (b *Bindings) ResolveAlert(alertID, decision string) error {
	_, err := on(b, func(ctx context.Context, s *session) (struct{}, error) {
		return struct{}{}, s.resolveAlert(ctx, alertID, decision)
	})
	return err
}

// GetSshAgent reports the app's SSH agent: on or off, socket, problem (spec/09, AP 2.12).
func (b *Bindings) GetSshAgent() (SSHAgentStatus, error) {
	return run(b, func(context.Context) (SSHAgentStatus, error) { return b.app.agentStatus() })
}

// SetSshAgentEnabled switches the app's SSH agent on or off.
func (b *Bindings) SetSshAgentEnabled(enabled bool) error {
	return do(b, func(context.Context) error { return b.app.setAgentEnabled(enabled) })
}

// GetSshKey returns the public side of an ssh-key item and how this device loads it.
func (b *Bindings) GetSshKey(itemID string) (SSHKeyInfo, error) {
	return run(b, func(context.Context) (SSHKeyInfo, error) { return b.app.sshKeyInfo(itemID) })
}

// SetSshKey sets how this device loads the key of an item (device-local, SA-7).
func (b *Bindings) SetSshKey(itemID string, settings SSHKeySettings) error {
	return do(b, func(context.Context) error { return b.app.setSSHKey(itemID, settings) })
}

// CopySshPublicKey copies the authorized_keys line of an ssh-key item.
func (b *Bindings) CopySshPublicKey(itemID string) (CopyResult, error) {
	return run(b, func(context.Context) (CopyResult, error) {
		line, err := b.app.sshPublicKey(itemID)
		if err != nil {
			return CopyResult{}, err
		}
		return b.copy(line)
	})
}

// GenerateSshKey makes a new key of a kind ("ed25519", "ecdsa" or "rsa"), writes it as an item into a vault and returns the
// item's id. The private key stays in the vault.
func (b *Bindings) GenerateSshKey(vaultID, title, comment, kind string) (string, error) {
	return run(b, func(ctx context.Context) (string, error) { return b.generateSSHKey(ctx, vaultID, title, comment, kind) })
}

// SaveSshKey writes the private key of an item into a file the user chooses, after the app asked for the user (present), with
// pin for a security key; false when the user cancelled. CodeNoCopies when the org of its vault forbids exports.
func (b *Bindings) SaveSshKey(itemID, pin string) (bool, error) {
	return run(b, func(ctx context.Context) (bool, error) { return b.app.saveSSHKey(ctx, itemID, pin) })
}

// SetUpSshGitSigning lets the key of an item sign Git commits on this device and copies the commands that set Git up for it.
// fingerprint is that of the key the user saw; CodeChanged if the item has another one by now.
func (b *Bindings) SetUpSshGitSigning(itemID, fingerprint string) (CopyResult, error) {
	return run(b, func(context.Context) (CopyResult, error) {
		setup, err := b.app.setUpGitSigning(itemID, fingerprint)
		if err != nil {
			return CopyResult{}, err
		}
		return b.copy(setup)
	})
}

// GetSshLog returns the local signature log, newest first (SA-20).
func (b *Bindings) GetSshLog() ([]SSHLogEntry, error) {
	return run(b, func(context.Context) ([]SSHLogEntry, error) { return b.app.sshLog() })
}

// GetSshConfirmation returns the open confirmation dialog of the agent, null if there is none. It is the only
// method that does not count as user activity: the UI calls it on every event of the agent, and a client of the
// socket must not keep the app from locking by sending requests.
func (b *Bindings) GetSshConfirmation() (*SSHConfirmation, error) {
	if err := b.ready(); err != nil {
		return nil, err
	}
	c, err := b.app.sshConfirmation()
	if err != nil {
		return nil, codeOf(err)
	}
	return c, nil
}

// GetAgentRequests returns the open agent requests that passed the device's checks (spec/23 AG-9, AG-10), oldest
// first; none is an empty list. The dialog shows the first one the user did not close (Escape decides nothing, 23 §5).
// Like GetSshConfirmation it does not count as user activity: the UI polls it while the app is unlocked, and an
// agent's requests must not keep the app from locking.
func (b *Bindings) GetAgentRequests() ([]AgentApproval, error) {
	if err := b.ready(); err != nil {
		return nil, err
	}
	rs, err := b.app.agentRequests(context.Background())
	if err != nil {
		return nil, codeOf(err)
	}
	return rs.Open, nil
}

// AnswerAgentRequest decides the agent request the dialog showed (its id and hash): "approve" or "deny" (spec/23
// AG-10, AG-11).
func (b *Bindings) AnswerAgentRequest(id, hash, decision string) error {
	return do(b, func(ctx context.Context) error { return b.app.answerAgent(ctx, id, hash, decision) })
}

// AnswerSshConfirmation answers the open dialog: "once", "ten-minutes" or "deny".
func (b *Bindings) AnswerSshConfirmation(id, decision string) error {
	return do(b, func(context.Context) error { return b.app.answerSSH(id, decision) })
}
