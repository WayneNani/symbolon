package keystore

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/sync"
)

// File keeps the platform secret in a 0600 file "platform-secret-<id>" of a directory (07 KS-6). It gives no user
// presence: anyone who can read the user's files can derive KEK_dev. Only for an explicit setting.
type File struct {
	Dir string
}

var _ Store = File{}

// Kind returns KindFile.
func (File) Kind() string { return KindFile }

func (f File) name(id string) string { return "platform-secret-" + id }

// Create writes a new secret atomically (sync.FileStore: temporary file, sync, rename, mode 0600).
func (f File) Create(_ context.Context, id string) (crypto.Secret, error) {
	if err := CheckID(id); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(f.Dir, 0o700); err != nil {
		return nil, err
	}
	s := NewSecret()
	if err := (sync.FileStore{Dir: f.Dir}).Save(f.name(id), s); err != nil {
		return nil, err
	}
	return s, nil
}

// Load reads the secret of id.
func (f File) Load(_ context.Context, id string) (crypto.Secret, error) {
	if err := CheckID(id); err != nil {
		return nil, err
	}
	b, err := (sync.FileStore{Dir: f.Dir}).Load(f.name(id))
	if errors.Is(err, sync.ErrNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if len(b) != SecretSize {
		return nil, ErrCorrupt
	}
	return crypto.Secret(b), nil
}

// Delete removes the file of id.
func (f File) Delete(_ context.Context, id string) error {
	return remove(f.Dir, id, f.name(id))
}

// remove deletes the file of a valid id; a missing one is no error.
func remove(dir, id, name string) error {
	if err := CheckID(id); err != nil {
		return err
	}
	err := os.Remove(filepath.Join(dir, name))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
