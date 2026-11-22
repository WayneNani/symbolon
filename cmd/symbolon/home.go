package main

import (
	"crypto/rand"
	"errors"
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
//	platform-secret   32 random bytes: the phase-1 software key store from which KEK_dev / KEK_machine are derived
//	device            the device record (deviceFile): server, account, wrapped state key, account.Saved
//	sync/state        the client state of core/sync, encrypted under K_state (07 §3)
//	machine/…         a machine's identity, state and secrets cache (core/machine)
//
// Phase-1 limitation (07 §2.2, 02 DV-2, DV-3): the platform secret is a plain 0600 file. Go cannot reach Secure
// Enclave, TPM or the OS keyrings without cgo or extra dependencies, so KEK_dev needs no user presence and anyone
// who can read the user's files can unwrap the device keys. The device registers its storage as "software".
const (
	fileDevice   = "device"
	filePlatform = "platform-secret"
	dirSync      = "sync"
	dirMachine   = "machine"
)

// home is the local data directory.
type home struct{ dir string }

// homeDir returns $SYMBOLON_HOME, else $XDG_DATA_HOME/symbolon, else ~/.local/share/symbolon.
func homeDir(e *env) (*home, error) {
	if d := e.getenv("SYMBOLON_HOME"); d != "" {
		return &home{dir: d}, nil
	}
	if d := e.getenv("XDG_DATA_HOME"); d != "" {
		return &home{dir: filepath.Join(d, "symbolon")}, nil
	}
	h := e.getenv("HOME")
	if h == "" {
		return nil, cliError("neither SYMBOLON_HOME, XDG_DATA_HOME nor HOME is set")
	}
	return &home{dir: filepath.Join(h, ".local", "share", "symbolon")}, nil
}

func (h *home) files() sync.FileStore { return sync.FileStore{Dir: h.dir} }
func (h *home) syncStore() sync.Store { return sync.FileStore{Dir: filepath.Join(h.dir, dirSync)} }
func (h *home) machineStore() sync.Store {
	return sync.FileStore{Dir: filepath.Join(h.dir, dirMachine)}
}

// create makes the directory tree with mode 0700.
func (h *home) create() error {
	for _, d := range []string{h.dir, filepath.Join(h.dir, dirSync), filepath.Join(h.dir, dirMachine)} {
		if err := errors.Join(os.MkdirAll(d, 0o700), os.Chmod(d, 0o700)); err != nil {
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

// platformSecret returns the platform secret, creating it on first use.
func (h *home) platformSecret() (crypto.Secret, error) {
	b, err := h.files().Load(filePlatform)
	if err == nil {
		if len(b) != crypto.KeySize {
			return nil, cliError("platform-secret has the wrong size")
		}
		return crypto.Secret(b), nil
	}
	if !errors.Is(err, sync.ErrNotFound) {
		return nil, err
	}
	s := make([]byte, crypto.KeySize)
	_, _ = rand.Read(s)
	if err := h.create(); err != nil {
		return nil, err
	}
	if err := h.files().Save(filePlatform, s); err != nil {
		return nil, err
	}
	return crypto.Secret(s), nil
}

// deviceFile is the device record. It holds no clear secret: the state key and the device keys (inside Saved) are
// wrapped under KEK_dev.
type deviceFile struct {
	V        uint64  `cbor:"v"`
	Server   string  `cbor:"server"`
	Handle   string  `cbor:"handle"`
	Account  logs.ID `cbor:"account"`
	Name     string  `cbor:"name"`
	KEKSalt  []byte  `cbor:"kek_salt"`
	StateKey []byte  `cbor:"state_key"`
	Saved    []byte  `cbor:"saved"`
}

// kek derives KEK_dev = HKDF(platform_secret, salt, LABEL("device-kek"), 32) (02 §7). Deviation: the salt is a
// random value stored in the device record, not the authority id, because account.Create, StartPairing and Recover
// take the KEK before they choose the authority id.
func kek(platform crypto.Secret, salt []byte) crypto.Secret {
	k, _ := crypto.HKDF(platform, salt, crypto.Label("device-kek"), crypto.KeySize)
	return k
}

// newKEK returns a fresh salt and the KEK derived with it.
func newKEK(platform crypto.Secret) ([]byte, crypto.Secret) {
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	return salt, kek(platform, salt)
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
	if f.V != 1 {
		return nil, cliError("the device record has an unknown version")
	}
	return &f, nil
}

func (h *home) saveDevice(f *deviceFile) error {
	b, _ := cbor.Marshal(f) // a struct of fixed types always encodes
	return h.files().Save(fileDevice, b)
}

// options returns the account options of this device.
func options(k crypto.Secret, name string, now func() uint64) account.Options {
	return account.Options{KEK: k, Storage: logs.StorageSoftware, Name: name, Now: now}
}
