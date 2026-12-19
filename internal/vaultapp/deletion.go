package vaultapp

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/internal/keystore"
)

// Deleting the account from the app (05 §15.1, OI-75), as `symbolon account delete`: the user types the account's
// handle, the app compares it with its device record and the device authority signs the request (AD-1); while the
// account is the only admin of a shared vault or the only owner of an org the server refuses and names them (AD-4).
// After the server confirmed, the app locks, removes its data directory's files and the platform secret (AD-8) and
// shows the setup again. Other devices of the account fail to sign in from then on.

// AccountInfo is getAccount: the account this device belongs to.
type AccountInfo struct {
	Handle string `json:"handle"`
	Server string `json:"server"`
	Device string `json:"device"`
}

// DeletionResult is deleteAccount.
type DeletionResult struct {
	// Deleted is true once the server deleted the account.
	Deleted bool `json:"deleted"`
	// Blockers are the vaults and orgs the account must hand over first (AD-4); nothing was deleted.
	Blockers []DeletionBlocker `json:"blockers"`
	// LocalRemoved is false when the account is deleted but the local data could not be removed completely.
	LocalRemoved bool `json:"localRemoved"`
}

// DeletionBlocker is a vault or org that keeps the account from being deleted.
type DeletionBlocker struct {
	// Kind is "vault" or "org".
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	Members int    `json:"members"`
}

// accountInfo describes the account of the session.
func (s *session) accountInfo() AccountInfo {
	return AccountInfo{Handle: s.rec.Handle, Server: s.rec.Server, Device: s.rec.Name}
}

// orgName names an org by its record, else by its id.
func (s *session) orgName(id logs.ID) string {
	for _, o := range s.anchorOrgs() {
		if o.ID == id {
			return o.Name
		}
	}
	return shortID(id)
}

// DeleteAccount deletes the account after the user typed its handle; on success the app is locked and its device
// is gone.
func (a *App) DeleteAccount(ctx context.Context, handle string) (DeletionResult, error) {
	a.mu.Lock()
	res, err := a.deleteAccountLocked(ctx, handle)
	a.mu.Unlock()
	if res.Deleted {
		a.cfg.OnLock(Locked)
	}
	return res, err
}

func (a *App) deleteAccountLocked(ctx context.Context, handle string) (DeletionResult, error) {
	s, err := a.session()
	if err != nil {
		return DeletionResult{}, err
	}
	if err := s.writable(); err != nil {
		return DeletionResult{}, err
	}
	if handle != s.rec.Handle {
		return DeletionResult{}, CodeInvalid // the handle does not match; nothing was deleted
	}
	res := DeletionResult{Blockers: []DeletionBlocker{}}
	blockers, err := s.conn.DeleteAccount(ctx, handle)
	if errors.Is(err, client.ErrBlocked) {
		for _, b := range blockers {
			v := DeletionBlocker{Kind: "vault", Members: int(b.Members)}
			if b.Org {
				v.Kind, v.Name = "org", s.orgName(b.ID)
			} else {
				v.Name = derefName(s.vaultName(b.ID), b.ID)
			}
			res.Blockers = append(res.Blockers, v)
		}
		return res, nil
	}
	if err != nil {
		return DeletionResult{}, err
	}
	rec := s.rec
	a.lockLocked()
	res.Deleted = true
	res.LocalRemoved = errors.Join(a.removeData(), a.deleteSecret(ctx, rec)) == nil
	return res, nil
}

// deleteSecret removes the platform secret of rec from the key store.
func (a *App) deleteSecret(ctx context.Context, rec *record) error {
	if rec.KeyStore == keyStoreKeys {
		return nil // only the wraps held it (07 KS-14a)
	}
	if a.cfg.Store == nil {
		return keystore.ErrUnavailable // unlocked with the security key (07 KS-10) while no key store is reachable
	}
	return a.cfg.Store.Delete(ctx, rec.StoreID)
}

func derefName(name *string, id logs.ID) string {
	if name == nil {
		return shortID(id)
	}
	return *name
}

// removeData removes the device record and every file of the data directory this app writes (AD-8); the directory
// itself stays.
func (a *App) removeData() error {
	errs := []error{os.RemoveAll(filepath.Join(a.cfg.Dir, fileDevice))}
	for _, name := range dataFiles() {
		errs = append(errs, os.RemoveAll(filepath.Join(a.cfg.Dir, name)))
	}
	return errors.Join(errs...)
}

// GetAccount returns the account of this device.
func (b *Bindings) GetAccount() (AccountInfo, error) {
	return on(b, func(_ context.Context, s *session) (AccountInfo, error) { return s.accountInfo(), nil })
}

// DeleteAccount deletes the account at the server after the user typed its handle ("invalid" when it does not match
// or the device may not write); the result names the vaults and orgs to hand over first (AD-4) or reports the
// deletion, after which the app is locked and set up anew.
func (b *Bindings) DeleteAccount(handle string) (DeletionResult, error) {
	return run(b, func(ctx context.Context) (DeletionResult, error) { return b.app.DeleteAccount(ctx, handle) })
}
