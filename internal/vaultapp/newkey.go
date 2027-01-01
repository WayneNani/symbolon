package vaultapp

import (
	"context"
	"errors"

	"golang.org/x/text/unicode/norm"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/internal/keystore"
)

// storedSecret is the platform secret of a new device in the key store the user chose (07 KS-14g); the zero value is none (a
// device with security keys only).
type storedSecret struct {
	store keystore.Store
	id    string
	// storage is what the device registers (DV-2).
	storage string
}

// newSecret creates the platform secret of a new device: in the system's key store, or with a pin in the TPM (07 KS-25).
func (a *App) newSecret(ctx context.Context, pin *string) (storedSecret, crypto.Secret, error) {
	n := storedSecret{store: a.cfg.Store, id: keystore.NewID(), storage: a.cfg.Storage}
	if pin != nil {
		n.store = a.tpm(a.dir, *pin)
	}
	if n.store == nil {
		return storedSecret{}, nil, keystore.ErrUnavailable
	}
	ps, err := n.store.Create(ctx, n.id)
	if err != nil {
		return storedSecret{}, nil, err
	}
	if pin != nil && a.cfg.TPM.Hardware(a.dir, n.id) {
		n.storage = logs.StorageHardware
	}
	return n, ps, nil
}

// drop deletes the secret of a device that did not come about.
func (n storedSecret) drop(ctx context.Context) {
	if n.store != nil {
		_ = n.store.Delete(context.WithoutCancel(ctx), n.id)
	}
}

// tpm is the TPM's key store for the account in dir, nil if the app has none.
func (a *App) tpm(dir, pin string) keystore.Store {
	if a.cfg.TPM == nil {
		return nil
	}
	return a.cfg.TPM.With(dir, []byte(norm.NFC.String(pin)))
}

// storeOf returns the key store that holds the platform secret of rec, a device in dir. Only reading the secret from the TPM
// needs the pin.
func (a *App) storeOf(dir string, rec *record, pin string) (keystore.Store, error) {
	st := a.cfg.Store
	if rec.KeyStore == keystore.KindTPM2 {
		st = a.tpm(dir, pin)
	}
	if st == nil || st.Kind() != rec.KeyStore {
		return nil, keystore.ErrUnavailable
	}
	return st, nil
}

// storedPlatformSecret reads the platform secret of rec. A device of the TPM asks for its PIN (CodeTPMPINRequired)
// once the TPM and the sealed secret are there.
func (a *App) storedPlatformSecret(ctx context.Context, rec *record, pin string) (crypto.Secret, error) {
	st, err := a.storeOf(a.dir, rec, pin)
	if err != nil {
		return nil, err
	}
	ps, err := st.Load(ctx, rec.StoreID)
	if errors.Is(err, keystore.ErrPIN) { // cannot be the PIN; the TPM counted no attempt
		if pin == "" {
			return nil, CodeTPMPINRequired
		}
		return nil, CodeTPMPIN
	}
	if err != nil {
		return nil, err
	}
	if len(ps) != keystore.SecretSize {
		return nil, keystore.ErrCorrupt
	}
	return ps, nil
}

// TPMStatus is the TPM's key store as the setup and the lock screen show it (07 KS-25).
type TPMStatus struct {
	// Available: this computer has a TPM that the app may offer. Problem is why it cannot be used now, else null.
	Available bool    `json:"available"`
	Problem   *string `json:"problem"`
	// MinPIN is the least length of a new PIN; Limited: the chip limits the guesses of a thief (KS-19, KS-21).
	MinPIN  int  `json:"minPin"`
	Limited bool `json:"limited"`
	// AttemptsLeft is how many wrong PINs the chip takes before it locks.
	AttemptsLeft int `json:"attemptsLeft"`
}

// TPMStatus reads the state of the TPM. It needs no unlocked app.
func (a *App) TPMStatus() TPMStatus {
	if a.cfg.TPM == nil {
		return TPMStatus{}
	}
	st, err := a.cfg.TPM.Status()
	out := TPMStatus{Available: true, MinPIN: st.MinPIN, Limited: st.Limited, AttemptsLeft: st.Left}
	if err != nil {
		code := codeOf(err)
		// No chip, or no broker that reaches it: the other ways of KS-14g stay.
		out.Available = code != CodeTPMMissing && code != CodeBrokerUnavailable
		out.Problem = ptr(string(code))
	}
	return out
}

// GetTPM is App.TPMStatus.
func (b *Bindings) GetTPM() (TPMStatus, error) {
	return run(b, func(context.Context) (TPMStatus, error) { return b.app.TPMStatus(), nil })
}

// UnlockWithPIN unlocks a device whose key the TPM seals under a PIN (07 KS-25).
func (b *Bindings) UnlockWithPIN(pin string) error {
	return do(b, func(ctx context.Context) error { return b.app.UnlockWithPIN(ctx, pin) })
}
