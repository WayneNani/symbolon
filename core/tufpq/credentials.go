package tufpq

import (
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/tuf"
)

// CredentialsFile is the path of the credentials file in the repository (PQ-1b).
const CredentialsFile = "release/tuf/pq-credentials.json" //nolint:gosec // G101: a file name, the file holds public credential ids

// ArchiveFile is the name the credentials file of epoch e gets when epoch e+1 starts: the renewal root of the new
// epoch is signed by the root keys of the old one as well (UP-6), so their credentials stay readable until then.
func ArchiveFile(e uint32) string { return fmt.Sprintf("pq-credentials-%d.json", e) }

// Limits of the credentials file.
const (
	MaxCredentialsSize = 64 << 10
	MaxKeys            = 16
	maxCredentialID    = 1023
	maxName            = 32
)

// ErrCredentials: the credentials file is malformed.
var ErrCredentials = errors.New("tufpq: malformed credentials file")

// Credentials is release/tuf/pq-credentials.json: the current epoch, its nonce and the YubiKey credential of each
// key (PQ-1, PQ-1b). Everything in it is public; the credentials are useless without the YubiKey and its PIN.
type Credentials struct {
	Epoch uint32 `json:"epoch"`
	Nonce string `json:"nonce"` // N_e, lowercase hex
	// Password is the check value of the root password of the epoch (PasswordCheck, lowercase hex), set by the
	// enrolment that generates it; empty until then.
	Password string       `json:"password,omitempty"`
	Keys     []Credential `json:"keys"`
}

// Credential is the derivation credential of one YubiKey for the RP ID tuf-pq.symbolon.space and the hybrid keys
// of its roles. The YubiKey holds one SSH credential per role (ssh:symbolon-tuf-root, ssh:symbolon-tuf-targets,
// ssh:symbolon-release; docs/release.md), so each role has its own hybrid key, and one derivation credential serves
// all of them.
type Credential struct {
	// Name is the owner's name of the YubiKey (A, B, C), 1 to 32 characters of A-Z, a-z, 0-9, '-' and '_'.
	Name string `json:"name"`
	// ID is the credential id, lowercase hex.
	ID string `json:"credential"`
	// Roles maps each role the YubiKey signs (root, targets, release) to the key id of its hybrid key in this epoch
	// (lowercase hex): the Ed25519 halves stay across epochs, so only the whole key names the epoch.
	Roles map[string]string `json:"roles"`
}

// NewCredentials returns the credentials of a new epoch with a nonce from the CSPRNG and no keys.
func NewCredentials(epoch uint32, nonce []byte) (*Credentials, error) {
	if epoch == 0 {
		return nil, ErrCredentials
	}
	if len(nonce) != NonceSize {
		return nil, ErrNonce
	}
	return &Credentials{Epoch: epoch, Nonce: hex.EncodeToString(nonce), Keys: []Credential{}}, nil
}

// ParseCredentials decodes and checks a credentials file strictly (tuf.DecodeStrict: no unknown fields, trailing
// data or repeated names), epoch from 1,
// a 32-byte nonce, at most 16 keys with distinct names, key ids and credential ids, each with at least one known
// role.
func ParseCredentials(b []byte) (*Credentials, error) {
	if len(b) > MaxCredentialsSize {
		return nil, ErrCredentials
	}
	var c Credentials
	if tuf.DecodeStrict(b, &c) != nil {
		return nil, ErrCredentials
	}
	if err := c.check(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Credentials) check() error {
	if c.Epoch == 0 {
		return ErrCredentials
	}
	if len(lowerHex(c.Nonce)) != NonceSize {
		return ErrCredentials
	}
	if c.Password != "" && len(lowerHex(c.Password)) != crypto.HashSize {
		return ErrCredentials
	}
	if len(c.Keys) > MaxKeys {
		return ErrCredentials
	}
	seen := map[string]bool{}
	for _, k := range c.Keys {
		if err := k.check(); err != nil {
			return err
		}
		ids := []string{"name:" + k.Name, "id:" + k.ID}
		for _, key := range k.Roles {
			ids = append(ids, "key:"+key)
		}
		for _, v := range ids {
			if seen[v] {
				return ErrCredentials
			}
			seen[v] = true
		}
	}
	return nil
}

func (k Credential) check() error {
	if !validName(k.Name) {
		return ErrCredentials
	}
	if len(k.Roles) == 0 {
		return ErrCredentials
	}
	for role, key := range k.Roles {
		if !slices.Contains(Roles, role) {
			return ErrCredentials
		}
		if len(lowerHex(key)) != keyIDSize {
			return ErrCredentials
		}
	}
	id := lowerHex(k.ID)
	if len(id) == 0 {
		return ErrCredentials
	}
	if len(id) > maxCredentialID {
		return ErrCredentials
	}
	return nil
}

// nameChars are the characters of a key name.
const nameChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

// validName reports whether s has 1 to 32 characters of A-Z, a-z, 0-9, '-' and '_'.
func validName(s string) bool {
	if s == "" {
		return false
	}
	if len(s) > maxName {
		return false
	}
	for _, c := range []byte(s) {
		if !strings.Contains(nameChars, string(c)) {
			return false
		}
	}
	return true
}

// keyIDSize is the size of a TUF key id (SHA-256).
const keyIDSize = 32

// CredentialID returns the credential id (checked by ParseCredentials).
func (k Credential) CredentialID() []byte { return lowerHex(k.ID) }

// NonceBytes returns N_e (checked by ParseCredentials and NewCredentials).
func (c *Credentials) NonceBytes() []byte { return lowerHex(c.Nonce) }

// SetPassword stores the check value of the root password p, which must be the first of the epoch.
func (c *Credentials) SetPassword(p Password) error {
	if c.Password != "" {
		return ErrPasswordSet
	}
	c.Password = hex.EncodeToString(PasswordCheck(c.Epoch, c.NonceBytes(), p))
	return nil
}

// CheckPassword compares p with the check value of the epoch.
func (c *Credentials) CheckPassword(p Password) error {
	if c.Password == "" {
		return ErrNoPassword
	}
	if subtle.ConstantTimeCompare(lowerHex(c.Password), PasswordCheck(c.Epoch, c.NonceBytes(), p)) != 1 {
		return ErrPasswordWrong
	}
	return nil
}

// Find returns the credential of the YubiKey that has the hybrid key with key id keyID in this epoch, and its role.
func (c *Credentials) Find(keyID string) (Credential, string, bool) {
	for _, k := range c.Keys {
		for role, id := range k.Roles {
			if id == keyID {
				return k, role, true
			}
		}
	}
	return Credential{}, "", false
}

// Put adds k, or replaces the entry with its name, and checks the result.
func (c *Credentials) Put(k Credential) error {
	next := *c
	next.Keys = slices.DeleteFunc(slices.Clone(c.Keys), func(x Credential) bool { return x.Name == k.Name })
	k.Roles = maps.Clone(k.Roles)
	next.Keys = append(next.Keys, k)
	if err := next.check(); err != nil {
		return err
	}
	*c = next
	return nil
}

// Marshal returns the file content: indented JSON with a final newline.
func (c *Credentials) Marshal() []byte {
	// Plain strings, numbers and slices always encode. Password is a public check value, not the password.
	b, _ := json.MarshalIndent(c, "", "  ") //nolint:gosec // G117: the check value of PQ-1c, not a secret
	return append(b, '\n')
}
