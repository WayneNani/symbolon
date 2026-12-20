package tufpq

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/WayneNani/symbolon/core/tuf"
)

// CredentialsFile is the path of the credentials file in the repository (PQ-1b).
const CredentialsFile = "release/tuf/pq-credentials.json" //nolint:gosec // G101: a file name, the file holds public credential ids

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
	Epoch uint32       `json:"epoch"`
	Nonce string       `json:"nonce"` // N_e, lowercase hex
	Keys  []Credential `json:"keys"`
}

// Credential is the credential of one YubiKey for the RP ID tuf-pq.symbolon.space and the Ed25519 halves of its
// roles. The YubiKey holds one SSH credential per role (ssh:symbolon-tuf-root, ssh:symbolon-tuf-targets,
// ssh:symbolon-release; docs/release.md), so each role has its own SSH half, and one derivation credential for all
// of them.
type Credential struct {
	// Name is the owner's name of the YubiKey (A, B, C), 1 to 32 characters of A-Z, a-z, 0-9, '-' and '_'.
	Name string `json:"name"`
	// ID is the credential id, lowercase hex.
	ID string `json:"credential"`
	// Roles maps each role the YubiKey signs (root, targets, release) to the SSH half of that role on the same
	// YubiKey: the base64 SSH wire encoding, as keyval.ssh of the hybrid key.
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

// ParseCredentials decodes and checks a credentials file strictly: no unknown fields or trailing data, epoch from 1,
// a 32-byte nonce, at most 16 keys with distinct names, SSH halves and credential ids, each with known roles in
// order and without repetition.
func ParseCredentials(b []byte) (*Credentials, error) {
	if len(b) > MaxCredentialsSize {
		return nil, ErrCredentials
	}
	var c Credentials
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(&c) != nil {
		return nil, ErrCredentials
	}
	if _, err := dec.Token(); err != io.EOF {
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
	if len(c.Keys) > MaxKeys {
		return ErrCredentials
	}
	seen := map[string]bool{}
	for _, k := range c.Keys {
		if err := k.check(); err != nil {
			return err
		}
		ids := []string{"name:" + k.Name, "id:" + k.ID}
		for _, ssh := range k.Roles {
			ids = append(ids, "ssh:"+ssh)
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
	for role, ssh := range k.Roles {
		if !slices.Contains(Roles, role) {
			return ErrCredentials
		}
		if _, err := sshKey(ssh); err != nil {
			return err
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

// SSHKey returns the SSH wire encoding of the Ed25519 half of role (checked by ParseCredentials), nil for a role
// the YubiKey does not sign.
func (k Credential) SSHKey(role string) []byte {
	blob, _ := sshKey(k.Roles[role])
	return blob
}

// sshKey decodes an SSH half: the canonical base64 of a key type of spec/16 UP-4.
func sshKey(text string) ([]byte, error) {
	blob, _ := base64.StdEncoding.Strict().DecodeString(text)
	if base64.StdEncoding.EncodeToString(blob) != text {
		return nil, ErrCredentials
	}
	if _, err := tuf.KeyFromBlob(blob); err != nil {
		return nil, ErrCredentials
	}
	return blob, nil
}

// CredentialID returns the credential id (checked by ParseCredentials).
func (k Credential) CredentialID() []byte { return lowerHex(k.ID) }

// NonceBytes returns N_e (checked by ParseCredentials and NewCredentials).
func (c *Credentials) NonceBytes() []byte { return lowerHex(c.Nonce) }

// Find returns the credential of the YubiKey that has the Ed25519 half ssh (wire encoding), and its role.
func (c *Credentials) Find(ssh []byte) (Credential, string, bool) {
	want := base64.StdEncoding.EncodeToString(ssh)
	for _, k := range c.Keys {
		for role, s := range k.Roles {
			if s == want {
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
	b, _ := json.MarshalIndent(c, "", "  ") // plain strings, numbers and slices always encode
	return append(b, '\n')
}
