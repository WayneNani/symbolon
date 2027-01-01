package vaultapp

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/keystore"
)

// A second account in one installation (12 EA-24, EA-25): a trustee who opens the account of an owner in need becomes a
// device of it and keeps the own one. Every account has a data directory of its own: the own account the one of the
// installation, another one <dir>/accounts/<account id>. Only one is open at a time, and the lock screen changes between
// them. The app always starts with the own account.

const dirAccounts = "accounts"

// AccountChoice is an account of this installation. ID is empty for the installation's own one.
type AccountChoice struct {
	ID      string `json:"id"`
	Handle  string `json:"handle"`
	Current bool   `json:"current"`
}

func (a *App) accountDir(id string) string {
	if id == "" {
		return a.cfg.Dir
	}
	return filepath.Join(a.cfg.Dir, dirAccounts, id)
}

// accounts lists the accounts of this installation if there are several. One whose record does not read is left out.
func (a *App) accounts() []AccountChoice {
	out := []AccountChoice{}
	others, _ := os.ReadDir(filepath.Join(a.cfg.Dir, dirAccounts))
	if len(others) == 0 {
		return out
	}
	ids := []string{""}
	for _, d := range others {
		ids = append(ids, d.Name())
	}
	for _, id := range ids {
		dir := a.accountDir(id)
		if r, err := loadRecord(dir); err == nil {
			out = append(out, AccountChoice{ID: id, Handle: r.Handle, Current: dir == a.dir})
		}
	}
	return out
}

// enter makes the account in dir the current one while the app is locked. Nothing that belongs to the one before stays.
func (a *App) enter(dir string) {
	a.dir, a.status, a.newState, a.setupRefused = dir, syncState{}, false, false
	if a.agent != nil {
		a.agentDropLocked("")
		a.agent.pending = nil
	}
}

// closedAccount returns the directory of an account to change to or to remove while the app is locked.
func (a *App) closedAccount(id string) (string, error) {
	if a.s != nil || a.onboard != nil || a.pairing != nil {
		return "", CodeInvalid
	}
	if _, ok := parseID(id); !ok && id != "" {
		return "", CodeNotFound
	}
	return a.accountDir(id), nil
}

// switchAccount changes to another account of this installation while the app is locked. The installation's own one may be
// missing: it is set up then.
func (a *App) switchAccount(id string) error {
	dir, err := a.closedAccount(id)
	if err != nil {
		return err
	}
	if _, err := loadRecord(dir); err != nil && (id != "" || !errors.Is(err, errNoDevice)) {
		return err
	}
	a.enter(dir)
	return nil
}

// removeAccount removes what this installation holds of another account than its own, and returns to the own one. The device
// stays in the account's log until the owner removes it.
func (a *App) removeAccount(ctx context.Context, id string) error {
	dir, err := a.closedAccount(id)
	if err != nil {
		return err
	}
	if id == "" {
		return CodeInvalid
	}
	rec, err := loadRecord(dir)
	if errors.Is(err, errNoDevice) {
		return err
	}
	if err == nil && rec.StoreID != "" {
		st, err := a.storeOf(dir, rec, "")
		if err == nil {
			err = st.Delete(ctx, rec.StoreID)
		}
		if err != nil && !errors.Is(err, keystore.ErrNotFound) && !errors.Is(err, keystore.ErrUnavailable) {
			return err
		}
	}
	a.enter(a.cfg.Dir)
	return os.RemoveAll(dir)
}

// openEmergency combines the shares of an own request and joins the owner's account as a new, unconfirmed device beside the
// own account, which it locks. handle is the owner's name at the server. Until the shares are combined and the server named
// the owner for the handle, nothing changes; a lock before the join ends it.
func (a *App) openEmergency(ctx context.Context, requestID, handle string, pin *string) error {
	var act *sync.EmergencyActivation
	defer func() {
		if act != nil {
			act.Secret.Wipe()
		}
	}()
	found := &onboarding{handle: strings.TrimSpace(handle)}
	seq, err := online(a, ctx, func(ctx context.Context, s *session) (uint64, error) {
		id, ok := parseID(requestID)
		if !ok {
			return 0, CodeNotFound
		}
		var err error
		if act, err = s.eng.CombineEmergency(ctx, s.d, s.conn, id); err != nil {
			return 0, err
		}
		if _, err := loadRecord(a.accountDir(act.Owner.String())); !errors.Is(err, errNoDevice) {
			return 0, CodeAccountOpen
		}
		if pin == nil && s.rec.KeyStore == keystore.KindTPM2 {
			return 0, CodeTPMPINRequired // never a weaker key store than the user chose (07 KS-14g)
		}
		if pin == nil && a.cfg.Store == nil {
			return 0, keystore.ErrUnavailable
		}
		found.server, found.name, found.rp = s.rec.Server, s.rec.Name, s.eng.RPID()
		if _, err := a.fetchRecovery(ctx, found); err != nil {
			return 0, err
		}
		if found.acct != act.Owner {
			return 0, CodeNotFound
		}
		a.lockLocked() // a lock of the user from now on shows in lockSeq
		return a.lockSeq, nil
	})
	if err != nil {
		return err
	}
	_, err = setUp(a, ctx, func(ctx context.Context) (struct{}, error) {
		if a.s != nil || a.lockSeq != seq {
			return struct{}{}, CodeLocked
		}
		own := a.dir
		a.enter(a.accountDir(act.Owner.String()))
		err := a.joinOwner(ctx, act, found, pin)
		if err != nil {
			a.dropOnboarding(ctx)
		}
		if _, missing := loadRecord(a.dir); errors.Is(missing, errNoDevice) {
			err = errors.Join(err, os.RemoveAll(a.dir))
			a.enter(own)
		}
		return struct{}{}, err
	})
	return err
}

func (a *App) joinOwner(ctx context.Context, act *sync.EmergencyActivation, found *onboarding, pin *string) error {
	o, err := a.joinTarget(ctx, found.server, found.handle, found.name, found.rp)
	if err != nil {
		return err
	}
	o.mode, o.acct, o.entries, o.envs = found.mode, found.acct, found.entries, found.envs
	a.onboard = o
	return a.recoverWith(ctx, o, pin, func(opts account.Options) (*account.Device, *account.Output, error) {
		return account.JoinEmergency(act.Owner, account.EmergencyJoin{Served: o.entries, Envelopes: o.envs,
			Authority: act.Authority, Secret: act.Secret}, opts)
	})
}

// OpenEmergency opens the account of an owner with the released shares of the own request (12 EA-24, EA-25) and locks the
// own account. handle is the owner's name at the server; "not-found" when it names another account, "account-open" when this
// installation has the account already. tpmPIN is the new PIN for the owner's account if the TPM is to seal its device key
// (07 KS-25), null for the system's key store; an own device in the TPM needs one (CodeTPMPINRequired).
func (b *Bindings) OpenEmergency(requestID, handle string, tpmPIN *string) error {
	return do(b, func(ctx context.Context) error { return b.app.openEmergency(ctx, requestID, handle, tpmPIN) })
}

// SwitchAccount changes to another account of this installation while the app is locked; "" is the installation's own.
func (b *Bindings) SwitchAccount(accountID string) error {
	return do(b, func(context.Context) error {
		b.app.mu.Lock()
		defer b.app.mu.Unlock()
		return b.app.switchAccount(accountID)
	})
}

// RemoveAccount removes another account than the own one from this installation while the app is locked.
func (b *Bindings) RemoveAccount(accountID string) error {
	return do(b, func(ctx context.Context) error {
		b.app.mu.Lock()
		defer b.app.mu.Unlock()
		return b.app.removeAccount(ctx, accountID)
	})
}
