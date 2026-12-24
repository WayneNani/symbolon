package main

import (
	"context"
	"flag"
	"fmt"

	"golang.org/x/text/unicode/norm"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/internal/keystore"
	"github.com/WayneNani/symbolon/internal/keystore/tpmstore"
)

// Key stores of the device's platform secret (02 §7, 07 §2.4, OI-38). The default is the 0600 file of phase 1
// (07 KS-6: no user presence; for servers and scripts). With --key-store secret-service the secret is an item of the
// dedicated, locked collection of the Secret Service, as in the desktop app (KS-1…KS-3): every command that opens
// the device unlocks the collection through the keyring daemon's own prompt (DV-3) and locks it again right after.
// Both register storage "software" (KS-4). With --key-store tpm2 the secret is sealed by the TPM under a PIN
// (KS-17…KS-24): the file tpm-<store id> in the data directory holds the sealed object, every command that opens the
// device asks for the PIN, and the device registers "hardware" unless the TPM is a known software TPM or does not limit
// the PIN guesses of a thief (KS-22). The device record names the store and its store id; a record without them is a file device. The CLI never falls back
// from one store to another on its own.

// keyStoreFlag adds --key-store to a command that creates a device.
func keyStoreFlag(fs *flag.FlagSet) *string {
	return fs.String("key-store", keystore.KindFile, "where the device key is kept: file (a 0600 file, no user "+
		"presence), secret-service (the keyring's locked collection, unlocked by its prompt for every command) or "+
		"tpm2 (sealed by the TPM under a PIN; choose a long one, docs/cli.md)")
}

// keyRef names the key store of a device in its record (empty for the file) and the storage the device registers
// (02 DV-2).
type keyRef struct {
	store, id string
	hardware  bool
}

// storage returns the storage value of 02 DV-2 for the device's add-authority entry or genesis.
func (r keyRef) storage() string {
	if r.hardware {
		return logs.StorageHardware
	}
	return logs.StorageSoftware
}

// checkKeyStore checks a --key-store value before anything is created.
func checkKeyStore(kind string) error {
	switch kind {
	case keystore.KindFile, keystore.KindSecretService, keystore.KindTPM2:
		return nil
	}
	return usageErr("--key-store must be %s, %s or %s", keystore.KindFile, keystore.KindSecretService,
		keystore.KindTPM2)
}

// tpmStore returns the TPM2 key store of the data directory (07 KS-17…KS-24).
func (e *env) tpmStore(h *home) tpmstore.Store {
	return tpmstore.Store{Dir: h.dir, Open: e.tpm, PIN: func(_ context.Context, create bool, minLen int) ([]byte, error) {
		return tpmPIN(e, create, minLen)
	}, Weak: func(l tpmstore.Limit, create bool) { warnTPM(e, l, create) }}
}

// warnTPM tells the user that the TPM does not limit the PIN guesses of a thief (KS-21): in full before a new PIN is
// chosen, with the reason and the minimum length that follows from it (KS-19), in one line at every unlock.
func warnTPM(e *env, l tpmstore.Limit, create bool) {
	if !create {
		fmtNotice(e, "reminder: this TPM does not stop a thief from guessing the PIN; only a long PIN protects "+
			"(docs/cli.md)")
		return
	}
	why, fix := "This computer's TPM has no lockout password. Whoever has the computer can reset the TPM's count of "+
		"wrong PINs and go on guessing.", "Set a lockout password for the TPM first ('tpm2_changeauth -c lockout') "+
		"and keep it in a safe place."
	if l == tpmstore.LimitLoose {
		why = "This computer's TPM is set to allow a very large number of wrong PINs."
		fix = "Lower the TPM's limit for wrong PINs first ('tpm2_dictionarylockout --setup-parameters')."
	}
	fmt.Fprintf(e.stderr, `
WARNING: the TPM does not protect a short PIN if this computer is stolen.
  %s
  A 6-digit PIN can then be found within days, and with it the thief opens this device's vaults.
  The new PIN therefore needs at least %d characters here (otherwise %d). Letters are allowed.
What helps:
  - Choose a long PIN: best 12 random letters and digits, or 5 random words.
  - %s
  - If the computer is ever stolen, remove this device from another one at once ('symbolon devices rm').
The device is registered as "software", not as "hardware". Details: docs/cli.md.

`, why, l.MinPIN(), tpmstore.MinPIN, fix)
}

// tpmPIN asks for the TPM PIN (KS-19): a new one of at least minLen characters twice, NFC-normalised.
func tpmPIN(e *env, create bool, minLen int) ([]byte, error) {
	if !create {
		p, err := e.secret("TPM PIN: ")
		return []byte(norm.NFC.String(p)), err
	}
	p, err := e.secret(fmt.Sprintf("New TPM PIN (at least %d characters, longer is better; letters are allowed): ", minLen))
	if err != nil {
		return nil, err
	}
	p = norm.NFC.String(p)
	if err := tpmstore.CheckPIN([]byte(p), minLen); err != nil {
		return nil, err
	}
	q, err := e.secret("Repeat the TPM PIN: ")
	if err != nil {
		return nil, err
	}
	if norm.NFC.String(q) != p {
		return nil, cliError("the two PINs differ; nothing was created")
	}
	return []byte(p), nil
}

// secretService returns the Secret Service store; without one on the session bus it is keystore.ErrUnavailable.
func (e *env) secretService() (keystore.Store, error) {
	api, err := e.secrets()
	if err != nil {
		return nil, err
	}
	return keystore.SecretService{API: api}, nil
}

// newPlatformSecret creates the platform secret of a new device in the chosen store (checkKeyStore before).
func newPlatformSecret(ctx context.Context, e *env, h *home, kind string) (crypto.Secret, keyRef, error) {
	if kind == keystore.KindFile {
		ps, err := h.createPlatformSecret(ctx, e)
		return ps, keyRef{}, err
	}
	if kind == keystore.KindTPM2 {
		st := e.tpmStore(h)
		id := keystore.NewID()
		ps, err := st.Create(ctx, id)
		if err != nil {
			return nil, keyRef{}, err
		}
		info, err := st.Info(id)
		invariant(err) // Create has just written the sealed object
		return ps, keyRef{store: keystore.KindTPM2, id: id, hardware: info.Hardware}, nil
	}
	st, err := e.secretService()
	if err != nil {
		return nil, keyRef{}, err
	}
	id := keystore.NewID()
	ps, err := st.Create(ctx, id)
	if err != nil {
		return nil, keyRef{}, err
	}
	return ps, keyRef{store: keystore.KindSecretService, id: id}, nil
}

// loadPlatformSecret returns the platform secret of the device whose record is f.
func loadPlatformSecret(ctx context.Context, e *env, h *home, f *deviceFile) (crypto.Secret, error) {
	switch f.KeyStore {
	case "":
		return h.platformSecret()
	case keystore.KindSecretService:
		st, err := e.secretService()
		if err != nil {
			return nil, err
		}
		return st.Load(ctx, f.StoreID)
	case keystore.KindTPM2:
		return e.tpmStore(h).Load(ctx, f.StoreID)
	}
	return nil, cliError(fmt.Sprintf("the device record names an unknown key store %q", f.KeyStore))
}

// deletePlatformSecret removes a Secret Service item of a device whose data is gone (account deletion); a file is
// removed with the data directory.
func deletePlatformSecret(ctx context.Context, e *env, f *deviceFile) error {
	if f.KeyStore != keystore.KindSecretService {
		return nil
	}
	st, err := e.secretService()
	if err != nil {
		return err
	}
	return st.Delete(ctx, f.StoreID)
}

// storageLine describes where the device key is kept (symbolon status); storage is the value the account log
// registered for the device (02 DV-2, DV-4).
func storageLine(storage string, f *deviceFile) string {
	switch f.KeyStore {
	case keystore.KindSecretService:
		return "software (Secret Service, collection " + keystore.CollectionLabel + ", unlocked by its prompt)"
	case keystore.KindTPM2:
		return storage + " (sealed by the TPM under a PIN)"
	}
	return "software (platform secret in a 0600 file, no user presence)"
}

// registeredStorage returns the storage the account log registered for the device's authority (02 DV-4: recorded
// once), software if the log does not list it.
func registeredStorage(l *logs.AccountLog, authority logs.ID) string {
	if a, ok := l.Authority(authority); ok {
		return a.Storage
	}
	return logs.StorageSoftware
}
