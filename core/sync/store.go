package sync

import (
	"crypto/rand"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	stdsync "sync"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
)

// Labels of the client state (spec 01 §13, 02 §11, 07 §3).
const (
	labelState    = "client-state"
	labelStateKey = "state-key"
	// StateFile is the file name of the client state (07 §3 CS-2).
	StateFile = "state"
	// MaxStateFile bounds a stored state file before it is decoded, and before it is written (CS-22).
	MaxStateFile = cbor.MaxInput
	// StateReserve is the part of MaxStateFile that the transparency view and the accepted items of vaults other than
	// the personal one leave free (CS-22), so that a large tree or a large shared vault cannot keep this device from
	// recording marks, pins and the personal vault.
	StateReserve = 2 << 20
)

// stateLimit is MaxStateFile and stateReserve StateReserve; tests lower them to reach the bounds without megabytes.
var (
	stateLimit   = MaxStateFile
	stateReserve = StateReserve
)

// Store persists the encrypted files of one holder (07 §3). Save replaces a file atomically (CS-4). Load of a
// missing file returns ErrNotFound.
type Store interface {
	Load(name string) ([]byte, error)
	Save(name string, data []byte) error
}

// MemStore is a Store in memory, for tests and short-lived clients. It is safe for concurrent use.
type MemStore struct {
	mu    stdsync.Mutex
	files map[string][]byte
	locks map[string]bool
}

// NewMemStore returns an empty MemStore.
func NewMemStore() *MemStore { return &MemStore{files: map[string][]byte{}, locks: map[string]bool{}} }

// Load implements Store.
func (m *MemStore) Load(name string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.files[name]
	if !ok {
		return nil, ErrNotFound
	}
	return append([]byte{}, b...), nil
}

// Save implements Store.
func (m *MemStore) Save(name string, data []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.files[name] = append([]byte{}, data...)
	return nil
}

// FileStore is a Store in a directory. Files are written to a temporary file, synced and renamed (CS-4). Names
// consist of lowercase letters, digits and hyphens.
type FileStore struct {
	Dir string
}

var fileName = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)

func (f FileStore) path(name string) (string, error) {
	if !fileName.MatchString(name) {
		return "", ErrInvalid
	}
	return filepath.Join(f.Dir, name), nil
}

// Load implements Store.
func (f FileStore) Load(name string) ([]byte, error) {
	p, err := f.path(name)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(p) //nolint:gosec // G304: the name is validated, the directory is the caller's
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotFound
	}
	return b, err
}

// Save implements Store: write a temporary file in the same directory, sync it, rename it over the target and
// sync the directory.
func (f FileStore) Save(name string, data []byte) error {
	p, err := f.path(name)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(f.Dir, "."+name+".tmp-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if err := writeFile(tmp, data); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), p); err != nil {
		return err
	}
	return syncDirectory(f.Dir)
}

// Seams for tests that make the write or the directory sync fail.
var (
	writeFile     = writeSync
	syncDirectory = syncDir
)

// writeSync writes data to the file, syncs and closes it.
func writeSync(file *os.File, data []byte) error {
	_, werr := file.Write(data)
	serr := file.Sync()
	cerr := file.Close()
	return errors.Join(werr, serr, cerr)
}

// syncDir syncs a directory so that a rename survives a crash.
func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // G304: the caller's state directory
	if err != nil {
		return err
	}
	serr := d.Sync()
	cerr := d.Close()
	return errors.Join(serr, cerr)
}

// sealedFile is the stored form of an encrypted client file (CS-2): the write counter in clear (it is part of the
// associated data) and CAEAD(K_state, "client-state", {holder, file, counter}, content).
type sealedFile struct {
	V       uint64 `cbor:"v"`
	Counter uint64 `cbor:"counter"`
	Sealed  []byte `cbor:"sealed"`
}

// stateAD is the associated data of an encrypted client file (02 §11 client-state).
type stateAD struct {
	Holder  ID     `cbor:"holder"`
	File    string `cbor:"file"`
	Counter uint64 `cbor:"counter"`
}

// SealState encrypts a client state under the state key (CS-2) for StateFile, bound to holder and counter. A state
// that OpenState would refuse for its size or the length of a list is ErrStateTooLarge (CS-22).
func SealState(key crypto.Secret, s *ClientState) ([]byte, error) {
	pt := s.Encode()
	if cbor.Fits(pt) != nil {
		return nil, ErrStateTooLarge
	}
	ad := must(cbor.Marshal(stateAD{Holder: s.Holder, File: StateFile, Counter: s.Counter}))
	ct, err := crypto.CAEADSeal(key, labelState, ad, pt)
	if err != nil {
		return nil, errors.Join(ErrInvalid, err)
	}
	b := must(cbor.Marshal(sealedFile{V: stateVersion, Counter: s.Counter, Sealed: ct}))
	if len(b) > stateLimit {
		return nil, ErrStateTooLarge
	}
	return b, nil
}

// room reports whether a state has room for what it holds now and stateReserve more (CS-22): ErrStateTooLarge
// otherwise. The copies of logs do not count, since save drops them when they do not fit.
func room(w *ClientState) error {
	c := *w
	c.Copies, c.AccountLog = nil, nil
	if len(c.Encode()) > stateLimit-stateReserve {
		return ErrStateTooLarge
	}
	return nil
}

// OpenState decrypts and decodes a stored state file of holder: the file decodes strictly, the CAEAD opens with
// {holder, "state", counter}, the state decodes (DecodeState), names holder and carries the same counter. Failures
// are ErrState (wrapping crypto.ErrAuth for a failed decryption).
func OpenState(key crypto.Secret, holder ID, b []byte) (*ClientState, error) {
	if len(b) > MaxStateFile {
		return nil, ErrState
	}
	var f sealedFile
	if err := cbor.Unmarshal(b, &f); err != nil {
		return nil, ErrState
	}
	if f.V != stateVersion {
		return nil, ErrState
	}
	ad := must(cbor.Marshal(stateAD{Holder: holder, File: StateFile, Counter: f.Counter}))
	pt, err := crypto.CAEADOpen(key, labelState, ad, f.Sealed)
	if err != nil {
		return nil, errors.Join(ErrState, err)
	}
	s, err := DecodeState(pt)
	if err != nil {
		return nil, err
	}
	if s.Holder != holder {
		return nil, ErrState
	}
	if s.Counter != f.Counter {
		return nil, ErrState
	}
	return s, nil
}

// holderAD is the associated data of the state-key wrap (02 §11 wrap/state-key).
type holderAD struct {
	Holder ID `cbor:"holder"`
}

// NewStateKey creates K_state = random(32) and its wrap Wrap(KEK_dev, "state-key", {holder}, K_state) (07 §2.2,
// CS-3). The wrap is stored by the platform module beside the state file.
func NewStateKey(kek crypto.Secret, holder ID) (crypto.Secret, []byte, error) {
	key := make(crypto.Secret, crypto.KeySize)
	_, _ = rand.Read(key) // crypto/rand.Read never fails (Go ≥ 1.24)
	w, err := crypto.Wrap(kek, labelStateKey, must(cbor.Marshal(holderAD{Holder: holder})), key)
	if err != nil {
		return nil, nil, errors.Join(ErrInvalid, err)
	}
	return key, w, nil
}

// OpenStateKey unwraps K_state (crypto.ErrAuth for a wrong KEK, holder or wrap).
func OpenStateKey(kek crypto.Secret, holder ID, wrap []byte) (crypto.Secret, error) {
	return crypto.Unwrap(kek, labelStateKey, must(cbor.Marshal(holderAD{Holder: holder})), wrap)
}
