package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
)

// Local storage (docs/cli.md "Lokale Daten"). Everything lives in one directory, mode 0700, files 0600:
//
//	.lock-session     the lock one command holds while it works on this directory (07 CS-4a); empty, never deleted
//	platform-secret   32 random bytes: the default software key store from which KEK_dev / KEK_machine are derived
//	tpm-<store id>    with --key-store tpm2: the platform secret sealed by the TPM under a PIN (07 KS-18)
//	device            the device record (deviceFile): server, account, wrapped state key, account.Saved
//	sync/state        the client state of core/sync, encrypted under K_state (07 §3)
//	machine/…         a machine's identity, state and secrets cache (core/machine)
//
// Default key store (07 §2.2, 02 DV-2, DV-3): the platform secret is a plain 0600 file, so KEK_dev needs no user
// presence and anyone who can read the user's files can unwrap the device keys; the device registers its storage as
// "software". --key-store secret-service and tpm2 choose another store (keystore.go).
const (
	fileDevice   = "device"
	filePlatform = "platform-secret"
	dirSync      = "sync"
	dirMachine   = "machine"
)

// home is the local data directory.
type home struct {
	dir   string
	store func(dir string) sync.Store // nil: sync.FileStore
}

// homeDir returns $SYMBOLON_HOME, else $XDG_DATA_HOME/symbolon, else ~/.local/share/symbolon.
func homeDir(e *env) (*home, error) {
	if d := e.getenv("SYMBOLON_HOME"); d != "" {
		return &home{dir: d, store: e.store}, nil
	}
	if d := e.getenv("XDG_DATA_HOME"); d != "" {
		return &home{dir: filepath.Join(d, "symbolon"), store: e.store}, nil
	}
	h := e.getenv("HOME")
	if h == "" {
		return nil, cliError("neither SYMBOLON_HOME, XDG_DATA_HOME nor HOME is set")
	}
	return &home{dir: filepath.Join(h, ".local", "share", "symbolon"), store: e.store}, nil
}

// open returns the store of a directory of the data directory.
func (h *home) open(dir string) sync.Store {
	if h.store != nil {
		return h.store(dir)
	}
	return sync.FileStore{Dir: dir}
}

func (h *home) files() sync.Store        { return h.open(h.dir) }
func (h *home) syncStore() sync.Store    { return h.open(filepath.Join(h.dir, dirSync)) }
func (h *home) machineStore() sync.Store { return h.open(filepath.Join(h.dir, dirMachine)) }

// create makes the directory tree with mode 0700.
func (h *home) create() error {
	for _, d := range []string{h.dir, filepath.Join(h.dir, dirSync), filepath.Join(h.dir, dirMachine)} {
		if err := errors.Join(os.MkdirAll(d, 0o700), os.Chmod(d, 0o700)); err != nil { //nolint:gosec // G302: a directory needs its search bit
			return err
		}
	}
	return nil
}

// kind reports what the directory holds: "device", "machine" or "".
func (h *home) kind() (string, error) {
	_, err := h.files().Load(fileDevice)
	if err == nil {
		return "device", nil
	}
	if !errors.Is(err, sync.ErrNotFound) {
		return "", err
	}
	ok, err := machine.Exists(h.machineStore())
	if err != nil {
		return "", err
	}
	if ok {
		return "machine", nil
	}
	return "", nil
}

// requireEmpty fails if the directory already holds a device or machine.
func (h *home) requireEmpty() error {
	k, err := h.kind()
	if err != nil {
		return err
	}
	if k != "" {
		return errExists
	}
	return nil
}

// platformSecret returns the platform secret of the device or machine in this directory. A missing one is an error and
// is not replaced: nothing that the lost one protected would open with a new one, and a restored file still does.
func (h *home) platformSecret() (crypto.Secret, error) {
	b, err := h.files().Load(filePlatform)
	if errors.Is(err, sync.ErrNotFound) {
		return nil, errNoPlatform
	}
	if err != nil {
		return nil, err
	}
	if len(b) != crypto.KeySize {
		return nil, cliError("platform-secret has the wrong size")
	}
	return crypto.Secret(b), nil
}

// createPlatformSecret returns the platform secret for a device or machine that is being set up: one that an earlier
// setup left behind, else a new one. Two setups at the same time get the same one (the lock).
func (h *home) createPlatformSecret(ctx context.Context, e *env) (crypto.Secret, error) {
	if err := h.create(); err != nil {
		return nil, err
	}
	release, err := h.lock(ctx, e)
	if err != nil {
		return nil, err
	}
	defer release()
	ps, err := h.platformSecret()
	if !errors.Is(err, errNoPlatform) {
		return ps, err
	}
	s := make([]byte, crypto.KeySize)
	_, _ = rand.Read(s)
	if err := h.files().Save(filePlatform, s); err != nil {
		return nil, err
	}
	return crypto.Secret(s), nil
}

// deviceVersion is the format version of the device record. Version 1 (pre-alpha) derived KEK_dev from a random
// salt and stored Saved in clear; it is not read any more (OI-35, 07 CS-12): remove the directory and pair or
// recover the device again.
const deviceVersion = 2

// deviceFile is the device record. It holds no clear secret and no clear device state: the state key is wrapped
// under KEK_dev and the saved device state (07 CS-11, with the device keys wrapped inside) is sealed under KEK_dev
// (CS-12). The authority id is in clear because KEK_dev is derived from it (02 §7).
type deviceFile struct {
	V         uint64  `cbor:"v"`
	Server    string  `cbor:"server"`
	Handle    string  `cbor:"handle"`
	Account   logs.ID `cbor:"account"`
	Name      string  `cbor:"name"`
	Authority logs.ID `cbor:"authority"`
	StateKey  []byte  `cbor:"state_key"`
	Saved     []byte  `cbor:"saved"`
	// KeyStore and StoreID name the key store of the platform secret (OI-38): empty for the 0600 file,
	// "secret-service" with the item's store id (07 KS-1).
	KeyStore string `cbor:"key_store,omitempty"`
	StoreID  string `cbor:"store_id,omitempty"`
}

// kek derives KEK_dev = HKDF(platform_secret, salt = authority id, LABEL("device-kek"), 32) (02 §7).
func kek(platform crypto.Secret, authority logs.ID) crypto.Secret {
	k, _ := account.DeviceKEK(platform, authority) // the platform secret is 32 bytes (platformSecret)
	return k
}

// savedAD is the associated data of the sealed saved state (07 CS-2, CS-12).
type savedAD struct {
	Holder  logs.ID `cbor:"holder"`
	File    string  `cbor:"file"`
	Counter uint64  `cbor:"counter"`
}

// sealSaved seals an encoded account.Saved under KEK_dev (07 CS-12).
func sealSaved(k crypto.Secret, authority logs.ID, saved []byte) []byte {
	ad, _ := cbor.Marshal(savedAD{Holder: authority, File: fileDevice})
	ct, _ := crypto.CAEADSeal(k, "client-state", ad, saved) // a 32-byte key never fails
	return ct
}

// openSaved opens and decodes a sealed saved state of authority; it must name that authority.
func openSaved(k crypto.Secret, authority logs.ID, sealed []byte) (*account.Saved, error) {
	ad, _ := cbor.Marshal(savedAD{Holder: authority, File: fileDevice})
	pt, err := crypto.CAEADOpen(k, "client-state", ad, sealed)
	if err != nil {
		return nil, fmt.Errorf("%w: the device state does not open with this platform secret", account.ErrSaved)
	}
	s, err := account.DecodeSaved(pt)
	if err != nil {
		return nil, err
	}
	if s.Authority != authority {
		return nil, account.ErrSaved
	}
	return s, nil
}

func (h *home) loadDevice() (*deviceFile, error) {
	b, err := h.files().Load(fileDevice)
	if errors.Is(err, sync.ErrNotFound) {
		return nil, errNoHome
	}
	if err != nil {
		return nil, err
	}
	var f deviceFile
	if err := cbor.Unmarshal(b, &f); err != nil {
		return nil, cliError("the device record does not decode")
	}
	if f.V != deviceVersion {
		return nil, cliError("the device record has an unknown or outdated version (pre-alpha formats are not " +
			"migrated); remove the directory and pair or recover this device again")
	}
	return &f, nil
}

func (h *home) saveDevice(f *deviceFile) error {
	b, _ := cbor.Marshal(f) // a struct of fixed types always encodes
	return h.files().Save(fileDevice, b)
}

// options returns the account options of this device; KEK_dev is derived from the platform secret per authority.
func options(platform crypto.Secret, storage, name string, now func() uint64) account.Options {
	return account.Options{Platform: platform, Storage: storage, Name: name, Now: now}
}
