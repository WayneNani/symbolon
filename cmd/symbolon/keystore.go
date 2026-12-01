package main

import (
	"context"
	"flag"
	"fmt"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/internal/keystore"
)

// Key stores of the device's platform secret (02 §7, 07 §2.4, OI-38). The default is the 0600 file of phase 1
// (07 KS-6: no user presence; for servers and scripts). With --key-store secret-service the secret is an item of the
// dedicated, locked collection of the Secret Service, as in the desktop app (KS-1…KS-3): every command that opens
// the device unlocks the collection through the keyring daemon's own prompt (DV-3) and locks it again right after.
// Both register storage "software" (KS-4). The device record names the store and the item's store id; a record
// without them is a file device. The CLI never falls back from one store to the other on its own.

// keyStoreFlag adds --key-store to a command that creates a device.
func keyStoreFlag(fs *flag.FlagSet) *string {
	return fs.String("key-store", keystore.KindFile, "where the device key is kept: file (a 0600 file, no user "+
		"presence) or secret-service (the keyring's locked collection, unlocked by its prompt for every command)")
}

// keyRef names the key store of a device in its record (empty for the file).
type keyRef struct {
	store, id string
}

// checkKeyStore checks a --key-store value before anything is created.
func checkKeyStore(kind string) error {
	if kind != keystore.KindFile && kind != keystore.KindSecretService {
		return usageErr("--key-store must be %s or %s", keystore.KindFile, keystore.KindSecretService)
	}
	return nil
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
		ps, err := h.platformSecret()
		return ps, keyRef{}, err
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

// storageLine describes where the device key is kept (symbolon status).
func storageLine(f *deviceFile) string {
	if f.KeyStore == keystore.KindSecretService {
		return "software (Secret Service, collection " + keystore.CollectionLabel + ", unlocked by its prompt)"
	}
	return "software (platform secret in a 0600 file, no user presence)"
}
