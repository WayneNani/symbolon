package ctap

import (
	"bytes"
	"encoding/binary"

	"github.com/fxamacker/cbor/v2"
)

// Flags of the authenticator data (WebAuthn §6.1).
const (
	FlagUP = 0x01
	FlagUV = 0x04
	FlagBE = 0x08
	FlagBS = 0x10
	FlagAT = 0x40
	FlagED = 0x80
)

const (
	authDataMin = 37 // rpIdHash(32) flags(1) signCount(4)
	aaguidSize  = 16
	// MaxCredentialID is the longest credential id accepted (WebAuthn: 1023 bytes, 02 §3).
	MaxCredentialID = 1023
	// maxAuthData bounds the authenticator data (a credential id, a COSE key and a few extensions).
	maxAuthData = 4096
)

// authData is parsed authenticator data (WebAuthn §6.1).
type authData struct {
	raw          []byte
	rpIDHash     []byte
	flags        byte
	credentialID []byte // AT only
	aaguid       []byte // AT only
	extensions   map[string]cbor.RawMessage
}

// parseAuthData parses authenticator data: the fixed part, the attested credential data when AT is set (credential
// id of 1…1023 bytes and one CBOR item, the public key) and the extensions map when ED is set, and nothing after
// them (SK-3).
func parseAuthData(b []byte) (*authData, error) {
	if len(b) < authDataMin {
		return nil, ErrResponse
	}
	if len(b) > maxAuthData {
		return nil, ErrResponse
	}
	d := &authData{raw: b, rpIDHash: b[:32], flags: b[32]}
	rest := b[authDataMin:]
	if d.flags&FlagAT != 0 {
		id, r, err := attested(rest)
		if err != nil {
			return nil, err
		}
		d.credentialID, d.aaguid, rest = id, rest[:aaguidSize], r
	}
	if d.flags&FlagED != 0 {
		var ext map[string]cbor.RawMessage
		r, err := decMode.UnmarshalFirst(rest, &ext)
		if err != nil {
			return nil, ErrResponse
		}
		d.extensions, rest = ext, r
	}
	if len(rest) != 0 {
		return nil, ErrResponse
	}
	return d, nil
}

// attested parses the attested credential data and returns the credential id and the rest after the public key.
func attested(b []byte) ([]byte, []byte, error) {
	if len(b) < aaguidSize+2 {
		return nil, nil, ErrResponse
	}
	n := int(binary.BigEndian.Uint16(b[aaguidSize:]))
	b = b[aaguidSize+2:]
	if n == 0 {
		return nil, nil, ErrResponse
	}
	if n > MaxCredentialID {
		return nil, nil, ErrResponse
	}
	if len(b) < n {
		return nil, nil, ErrResponse
	}
	id := b[:n]
	var key map[int]cbor.RawMessage
	rest, err := decMode.UnmarshalFirst(b[n:], &key)
	if err != nil {
		return nil, nil, ErrResponse
	}
	return id, rest, nil
}

// check verifies the rules of SK-3 that every response with user verification shares: the RP ID hash of rp and
// the flags UP and UV.
func (d *authData) check(rp RP) error { return d.checkFlags(rp, true) }

// checkFlags verifies the RP ID hash of rp and the flag UP. With uv the flag UV must be set (SK-3); without it (the
// exceptions of 07 KS-14c 2 and KS-16) it must be clear, and a set UV is ErrUVEnforced.
func (d *authData) checkFlags(rp RP, uv bool) error {
	if !bytes.Equal(d.rpIDHash, rp.hash()) {
		return ErrResponse
	}
	if d.flags&FlagUP == 0 {
		return ErrResponse
	}
	verified := d.flags&FlagUV != 0
	if verified == uv {
		return nil
	}
	if uv {
		return ErrResponse
	}
	return ErrUVEnforced
}

// hmacSecretOutput returns the encrypted hmac-secret output of an assertion's extensions.
func (d *authData) hmacSecretOutput() ([]byte, error) {
	raw, ok := d.extensions["hmac-secret"]
	if !ok {
		return nil, ErrNoHMACSecret
	}
	var out []byte
	if err := decMode.Unmarshal(raw, &out); err != nil {
		return nil, ErrResponse
	}
	return out, nil
}

// hmacSecretCreated reports the hmac-secret: true output of a registration.
func (d *authData) hmacSecretCreated() bool {
	raw, ok := d.extensions["hmac-secret"]
	if !ok {
		return false
	}
	var on bool
	if err := decMode.Unmarshal(raw, &on); err != nil {
		return false
	}
	return on
}

// credProtect returns the credProtect level a registration reports (0: none or malformed).
func (d *authData) credProtect() int {
	var level int
	if decMode.Unmarshal(d.extensions["credProtect"], &level) != nil {
		return 0
	}
	return level
}

// anonymised returns a copy of registration authenticator data with the AAGUID set to zero (SK-4 step 3).
func (d *authData) anonymised() []byte {
	out := bytes.Clone(d.raw)
	clear(out[authDataMin : authDataMin+aaguidSize])
	return out
}
