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

// run counts the call as activity, runs fn and maps its error to a Code.
func run[T any](b *Bindings, fn func(ctx context.Context) (T, error)) (T, error) {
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
		return with(b.app, func(s *session) (T, error) { return fn(ctx, s) })
	})
}

// GetAppInfo reports the platform and the unlock method (the key store's prompt: "polkit" names the Linux system
// prompt in the UI's catalogue).
func (b *Bindings) GetAppInfo() (AppInfo, error) {
	return run(b, func(context.Context) (AppInfo, error) {
		return AppInfo{Platform: b.app.cfg.Platform, UnlockMethod: "polkit"}, nil
	})
}

// GetLockState returns "locked" or "unlocked".
func (b *Bindings) GetLockState() (string, error) {
	return run(b, func(context.Context) (string, error) { return b.app.LockState(), nil })
}

// Unlock unlocks with the key store's prompt (07 KS-2).
func (b *Bindings) Unlock() error { return do(b, b.app.Unlock) }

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
	return on(b, func(_ context.Context, s *session) (Overview, error) { return s.overview(), nil })
}

// ListItems lists the live items of a query (no concealed values).
func (b *Bindings) ListItems(q ListQuery) ([]ItemSummary, error) {
	return on(b, func(_ context.Context, s *session) ([]ItemSummary, error) { return s.list(q) })
}

// GetItem returns one live item without concealed values.
func (b *Bindings) GetItem(itemID string) (ItemDetail, error) {
	return on(b, func(_ context.Context, s *session) (ItemDetail, error) {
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
	return on(b, func(_ context.Context, s *session) (string, error) {
		f, err := s.field(itemID, fieldID)
		return f.Value, err
	})
}

// CopyField writes one field value to the clipboard and clears it after the timeout.
func (b *Bindings) CopyField(itemID, fieldID string) (CopyResult, error) {
	return on(b, func(_ context.Context, s *session) (CopyResult, error) {
		f, err := s.field(itemID, fieldID)
		if err != nil {
			return CopyResult{}, err
		}
		return b.copy(f.Value)
	})
}

func (b *Bindings) copy(v string) (CopyResult, error) {
	if err := b.app.clip.copy(v); err != nil {
		return CopyResult{}, CodeUnavailable
	}
	return CopyResult{ClearsAfterSeconds: int(b.app.cfg.ClipboardTimeout / time.Second)}, nil
}

// GetTotpCode returns the current TOTP code of an item (never its seed).
func (b *Bindings) GetTotpCode(itemID string) (TotpCode, error) {
	return on(b, func(_ context.Context, s *session) (TotpCode, error) {
		return s.totp(itemID, b.app.cfg.Clock.Now())
	})
}

// CopyTotpCode copies the current TOTP code.
func (b *Bindings) CopyTotpCode(itemID string) (CopyResult, error) {
	return on(b, func(_ context.Context, s *session) (CopyResult, error) {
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
		u, err := with(b.app, func(s *session) (string, error) { return s.openURL(itemID, urlIndex) })
		if err != nil {
			return err
		}
		return b.app.cfg.Desktop.OpenURL(u)
	})
}

// SetFavorite marks or unmarks a favourite (device-local).
func (b *Bindings) SetFavorite(itemID string, favorite bool) error {
	return do(b, func(context.Context) error {
		_, err := with(b.app, func(s *session) (struct{}, error) { return struct{}{}, s.setFavorite(itemID, favorite) })
		return err
	})
}

// GeneratePassword returns a random password of 20 characters.
func (b *Bindings) GeneratePassword() (string, error) {
	return run(b, func(context.Context) (string, error) { return generatePassword(20), nil })
}

// CreateItem creates an item in a writable vault and returns its id.
func (b *Bindings) CreateItem(vaultID string, draft ItemDraft) (string, error) {
	return on(b, func(ctx context.Context, s *session) (string, error) { return s.create(ctx, vaultID, draft) })
}

// UpdateItem writes a new revision of a live item.
func (b *Bindings) UpdateItem(itemID string, draft ItemDraft) error {
	return b.write(func(ctx context.Context, s *session) error { return s.update(ctx, itemID, draft) })
}

func (b *Bindings) write(fn func(ctx context.Context, s *session) error) error {
	_, err := on(b, func(ctx context.Context, s *session) (struct{}, error) { return struct{}{}, fn(ctx, s) })
	return err
}

// AddAttachment asks for a file and attaches it; null when the user cancelled.
func (b *Bindings) AddAttachment(itemID string) (*AttachmentView, error) {
	return on(b, func(ctx context.Context, s *session) (*AttachmentView, error) {
		return s.addAttachment(ctx, itemID, b.app.cfg.Dialogs)
	})
}

// SaveAttachment asks where to save an attachment and writes it after every chunk verified; false when cancelled.
func (b *Bindings) SaveAttachment(itemID, attachmentID string) (bool, error) {
	return on(b, func(ctx context.Context, s *session) (bool, error) {
		return s.saveAttachment(ctx, itemID, attachmentID, b.app.cfg.Dialogs)
	})
}

// RemoveAttachment writes a revision without an attachment.
func (b *Bindings) RemoveAttachment(itemID, attachmentID string) error {
	return b.write(func(ctx context.Context, s *session) error { return s.removeAttachment(ctx, itemID, attachmentID) })
}

// ListTrash lists the items in the trash, most recently trashed first.
func (b *Bindings) ListTrash() ([]TrashedItem, error) {
	return on(b, func(_ context.Context, s *session) ([]TrashedItem, error) {
		out := []TrashedItem{}
		for _, e := range s.sorted() {
			if !inTrash(e) {
				continue
			}
			at := time.Unix(int64(e.plain.Trashed), 0)                                //nolint:gosec // G115: a Unix time in seconds
			purge := time.Unix(int64(e.plain.Trashed)+int64(items.TrashRetention), 0) //nolint:gosec // G115: as above
			v, _ := s.vault(e.vault)                                                  // indexed items belong to known vaults
			out = append(out, TrashedItem{ID: itemID(e.key), VaultID: e.vault.String(), Type: typeOf(e.plain),
				Title: e.plain.Title, TrashedAt: iso(at), PurgeAt: iso(purge), Writable: v.writable})
		}
		slices.SortStableFunc(out, func(x, y TrashedItem) int { return cmp.Compare(y.TrashedAt, x.TrashedAt) })
		return out, nil
	})
}

// MoveToTrash moves a live item to the trash.
func (b *Bindings) MoveToTrash(itemID string) error {
	return b.write(func(ctx context.Context, s *session) error { return s.setTrashed(ctx, itemID, true) })
}

// RestoreItem restores a trashed item.
func (b *Bindings) RestoreItem(itemID string) error {
	return b.write(func(ctx context.Context, s *session) error { return s.setTrashed(ctx, itemID, false) })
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
		return s.revealDiff(ctx, itemID, fromRev, toRev, entryID)
	})
}

// GetSecurityReport returns the security report (spec/10, without the breach check so far).
func (b *Bindings) GetSecurityReport() (SecurityReport, error) {
	return on(b, func(_ context.Context, s *session) (SecurityReport, error) { return s.securityReport(), nil })
}

// ResolveAlert decides a security alert. The desktop app raises no alerts yet (OI-75), so every id is unknown.
func (b *Bindings) ResolveAlert(alertID, decision string) error {
	return do(b, func(context.Context) error {
		_, err := with(b.app, func(*session) (struct{}, error) { return struct{}{}, CodeNotFound })
		return err
	})
}
