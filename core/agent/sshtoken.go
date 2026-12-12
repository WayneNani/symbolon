package agent

import (
	"bytes"
	"fmt"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
)

// SSH certificates (23 AG-20…AG-22, 22 BR-38, BR-42): for a secret that is an SSH certificate of a broker, the agent
// side generates an Ed25519 key per request and puts its public half into the request (Request.SSHKey). The human
// sees its fingerprint, the device copies it into the grant, and the broker certifies exactly that key. The token the
// broker seals to the agent is an SSHToken: the certificate and the host keys of the role for the request's host, so
// that the agent side can restrict the key to those hosts (09 SA-13).

// MaxSSHHostKeys bounds the host keys of an SSH token (the keys of one host of an ssh agent role, 22 BR-38).
const MaxSSHHostKeys = 8

// SSHToken is the value of a token for an SSH secret: the certificate (wire encoding) and the host keys or host CAs
// the certificate is meant for (09 SA-6 SSHHostRule).
type SSHToken struct {
	V     uint64              `cbor:"v"`
	Cert  []byte              `cbor:"cert"`
	Hosts []items.SSHHostRule `cbor:"hosts"`
}

// String returns crypto.Redacted: the certificate is a credential while it is valid.
func (SSHToken) String() string { return crypto.Redacted }

// GoString returns crypto.Redacted.
func (SSHToken) GoString() string { return crypto.Redacted }

// Encode returns the canonical CBOR encoding of the token (the value the broker seals, BR-42).
func (t *SSHToken) Encode() []byte { return must(cbor.Marshal(t)) }

// OpenSSHToken decodes the value of a token for a request with an SSH key strictly (AG-21): canonical CBOR without
// unknown keys, version 1, a certificate (crypto.ParseSSHCertBlob: canonical, signed by its CA) of type user and
// format SSHTypeEd25519Cert for exactly the request's key, and 1…MaxSSHHostKeys host rules of allowed public keys.
// It returns the token and the parsed certificate; every failure is ErrGrant.
func OpenSSHToken(r *Request, value []byte) (*SSHToken, *crypto.SSHCertInfo, error) {
	var t SSHToken
	if err := cbor.Unmarshal(value, &t); err != nil {
		return nil, nil, fmt.Errorf("%w: ssh token encoding", ErrGrant)
	}
	if t.V != Version {
		return nil, nil, ErrGrant
	}
	info, err := crypto.ParseSSHCertBlob(t.Cert)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrGrant, err)
	}
	if err := certFor(info, r.SSHKey); err != nil {
		return nil, nil, err
	}
	if !hostRulesOK(t.Hosts) {
		return nil, nil, fmt.Errorf("%w: ssh host keys", ErrGrant)
	}
	return &t, info, nil
}

// certFor checks that a certificate is an Ed25519 user certificate of the key.
func certFor(info *crypto.SSHCertInfo, key []byte) error {
	if info.Format != crypto.SSHTypeEd25519Cert {
		return fmt.Errorf("%w: certificate format", ErrGrant)
	}
	if info.Type != crypto.SSHCertUser {
		return fmt.Errorf("%w: not a user certificate", ErrGrant)
	}
	if !bytes.Equal(info.Key, key) {
		return fmt.Errorf("%w: the certificate is for another key", ErrGrant)
	}
	return nil
}

// hostRulesOK reports whether rules are 1…MaxSSHHostKeys rules of allowed public keys.
func hostRulesOK(rules []items.SSHHostRule) bool {
	if len(rules) == 0 {
		return false
	}
	if len(rules) > MaxSSHHostKeys {
		return false
	}
	for _, h := range rules {
		if crypto.CheckSSHPublicKey(h.Key) != nil {
			return false
		}
	}
	return true
}
