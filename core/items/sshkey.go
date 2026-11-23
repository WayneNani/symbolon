package items

import (
	"bytes"

	"github.com/WayneNani/symbolon/core/crypto"
)

// SSH key items (spec/04 §1.1 ssh-key, spec/09). An ssh-key item carries the private key text in its one
// ssh-private-key field, optionally the passphrase (passphrase field) and the authorized_keys line (ssh-public-key
// field), and optionally agent rules under the key "ssh". Rules in the item can only tighten the device's local
// settings (SA-6); whether a device loads the key into its agent is a local decision.

// Limits of the agent rules (IT-12).
const (
	MaxSSHHosts      = 64
	MaxSSHNamespaces = 16
)

// Errors of ssh-key items.
const (
	// ErrSSHItem reports an item that is no ssh-key item, is in the trash, or does not have exactly one private key
	// field and at most one passphrase and public key field.
	ErrSSHItem Error = "items: not a loadable ssh-key item"
	// ErrSSHPublicKey reports a public key field that is malformed or does not belong to the private key (SA-5).
	ErrSSHPublicKey Error = "items: ssh-public-key does not match the private key"
)

// SSHRules are the agent rules of an ssh-key item (SA-6). They can only tighten: Confirm forces a confirmation per
// use, Hosts restricts the destinations to these host keys or certificate authorities, Namespaces restricts SSHSIG
// signatures to these namespaces (intersected with the device's own list). An encoded rule set is never empty.
type SSHRules struct {
	Confirm    bool          `cbor:"confirm,omitempty"`
	Hosts      []SSHHostRule `cbor:"hosts,omitempty"`
	Namespaces []string      `cbor:"namespaces,omitempty"`
}

// SSHHostRule names an allowed destination: a host key, or with CA a certificate authority for host certificates.
type SSHHostRule struct {
	Key []byte `cbor:"key"`
	CA  bool   `cbor:"ca,omitempty"`
}

// ok checks agent rules; nil is valid (absent). An empty rule set is not canonical.
func (r *SSHRules) ok() bool {
	if r == nil {
		return true
	}
	if r.empty() {
		return false
	}
	if len(r.Hosts) > MaxSSHHosts {
		return false
	}
	for _, h := range r.Hosts {
		if crypto.CheckSSHPublicKey(h.Key) != nil {
			return false
		}
	}
	if len(r.Namespaces) > MaxSSHNamespaces {
		return false
	}
	for _, ns := range r.Namespaces {
		if !crypto.SSHNamespaceOK(ns) {
			return false
		}
	}
	return true
}

// empty reports whether no rule is set.
func (r *SSHRules) empty() bool {
	if r.Confirm {
		return false
	}
	if len(r.Hosts) > 0 {
		return false
	}
	return len(r.Namespaces) == 0
}

// SSHItemKey is the key of an ssh-key item: parsed within the limits of SA-3, checked against the public key field,
// with the comment of that field and the item's rules (zero if absent).
type SSHItemKey struct {
	Key     *crypto.SSHKey
	Comment string
	Rules   SSHRules
}

// SSHKey parses the key of an ssh-key item (SA-5); an item in the trash (TR-1) is not loadable. The public key is derived from the private key; a public key
// field must be a valid authorized_keys line of exactly that key, otherwise the key is not used (ErrSSHPublicKey).
// Errors of the key parser (crypto.ErrSSHKey, ErrSSHKeyLimit, ErrSSHPassphraseNeeded, ErrSSHPassphrase) are passed
// through.
func (p *Plain) SSHKey() (*SSHItemKey, error) {
	if p.Type != TypeSSHKey {
		return nil, ErrSSHItem
	}
	if p.InTrash() {
		return nil, ErrSSHItem
	}
	priv, n := fieldOf(p.Fields, KindSSHPrivateKey)
	if n != 1 {
		return nil, ErrSSHItem
	}
	pass, n := fieldOf(p.Fields, KindPassphrase)
	if n > 1 {
		return nil, ErrSSHItem
	}
	pub, nPub := fieldOf(p.Fields, KindSSHPublicKey)
	if nPub > 1 {
		return nil, ErrSSHItem
	}
	k, err := crypto.ParseSSHPrivateKey([]byte(priv), []byte(pass))
	if err != nil {
		return nil, err
	}
	out := &SSHItemKey{Key: k}
	if p.SSH != nil {
		out.Rules = *p.SSH
	}
	if nPub == 0 {
		return out, nil
	}
	blob, comment, _ := crypto.ParseSSHAuthorizedKey(pub) // a malformed line yields no blob and fails the comparison
	if !bytes.Equal(blob, k.PublicBlob()) {
		return nil, ErrSSHPublicKey
	}
	out.Comment = comment
	return out, nil
}

// fieldOf returns the value of the first field of a kind and the number of fields of that kind.
func fieldOf(fields []Field, kind string) (string, int) {
	v, n := "", 0
	for _, f := range fields {
		if f.Kind != kind {
			continue
		}
		if n == 0 {
			v = f.Value
		}
		n++
	}
	return v, n
}
