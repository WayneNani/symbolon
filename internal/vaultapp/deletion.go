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
	// AllowedFrom is the time from which this device may delete the account when it was added less than 7 days ago
	// (AD-1), as the server names it; null otherwise. Nothing was deleted.
	AllowedFrom *string `json:"allowedFrom"`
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
//
// The request runs without the app's mutex and a lock does not cancel it: a deletion that the server carried out while
// its answer was dropped would leave the local data of an account that is gone. When the app was locked meanwhile, the
// local data is removed all the same.
func (a *App) DeleteAccount(ctx context.Context, handle string) (DeletionResult, error) {
	var conn Conn
	rec, err := with(a, func(s *session) (*record, error) {
		if err := s.writable(); err != nil {
			return nil, err
		}
		if handle != s.rec.Handle {
			return nil, CodeInvalid // the handle does not match; nothing was deleted
		}
		conn = s.conn
		return s.rec, nil
	})
	if err != nil {
		return DeletionResult{}, err
	}
	blockers, err := conn.DeleteAccount(ctx, handle)
	if err != nil {
		return with(a, func(s *session) (DeletionResult, error) { return s.notDeleted(blockers, err) })
	}
	a.mu.Lock()
	a.lockLocked()
	err = a.removeData()
	a.mu.Unlock()
	a.tellLock()
	return DeletionResult{Blockers: []DeletionBlocker{}, Deleted: true,
		LocalRemoved: errors.Join(err, a.deleteSecret(ctx, rec)) == nil}, nil
}

// notDeleted is the result of a deletion that the server refused: the vaults and orgs to hand over first (AD-4), the
// time from which this device may delete the account (AD-1), or the error.
func (s *session) notDeleted(blockers []client.DeletionBlocker, err error) (DeletionResult, error) {
	res := DeletionResult{Blockers: []DeletionBlocker{}}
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
	var wait *client.DeletionWaitError
	if errors.As(err, &wait) {
		res.AllowedFrom = ptr(iso(wait.From))
		return res, nil
	}
	return DeletionResult{}, err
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
	errs := []error{os.RemoveAll(filepath.Join(a.dir, fileDevice))}
	for _, name := range dataFiles() {
		errs = append(errs, os.RemoveAll(filepath.Join(a.dir, name)))
	}
	if a.dir != a.cfg.Dir {
		errs = append(errs, os.RemoveAll(a.dir))
	}
	a.enter(a.cfg.Dir) // back to the own account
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
