// Package tpm2 is the TPM 2.0 client of the TPM2 key store (spec/07 KS-17…KS-24, OI-72): it seals a short secret to
// the storage primary key of the TPM's owner hierarchy under a PIN that the TPM's dictionary-attack protection
// guards, and unseals it again.
//
// It is a thin layer over github.com/google/go-tpm (package tpm2, the "direct" API; docs/entscheidungen.md
// 2026-12-21), the only package of the module that may import it (depguard): go-tpm encodes the commands, runs the
// sessions and checks the responses; this package chooses the templates, the policy and the sessions, retries what
// the TPM asks to retry, checks what go-tpm leaves to the caller (the shape and name of the storage key, the name
// of the loaded object, the public area of a stored object) and maps the outcomes to its errors. Nothing stays in
// the TPM after a call.
//
// Protection on the bus (KS-20): every session that carries a secret is salted with the storage primary key, so a
// passive listener on the bus between CPU and TPM (LPC/SPI sniffing) sees neither the PIN-derived authValue nor the
// sealed secret: Create sends the sensitive part encrypted (decrypt session), Unseal returns it encrypted (encrypt
// session), and go-tpm checks the HMAC of each response. The storage primary key is not certified; its name is
// recorded at sealing and compared on every unseal (trust on first use).
package tpm2

import (
	"encoding/binary"
	"errors"
	"fmt"

	gotpm "github.com/google/go-tpm/tpm2"
)

// Transport carries one command to the TPM and returns its response (the interface of go-tpm's transport.TPM).
type Transport interface {
	Send(cmd []byte) ([]byte, error)
}

// MaxResponse is the largest response the client accepts (the Linux TPM driver's buffer, TPM_BUFSIZE).
const MaxResponse = 4096

// Error is an error of this package.
type Error string

func (e Error) Error() string { return string(e) }

const (
	// ErrNoDevice: the TPM device node does not exist.
	ErrNoDevice Error = "tpm2: no TPM device"
	// ErrPermission: the TPM device node exists but the process may not open it (group tss).
	ErrPermission Error = "tpm2: no permission to open the TPM device"
	// ErrMalformed: a response does not parse, fails its HMAC check, or is not what was asked for.
	ErrMalformed Error = "tpm2: malformed or unauthenticated response"
	// ErrOwnerAuth: the owner hierarchy has an authorization value; the key store needs an empty one.
	ErrOwnerAuth Error = "tpm2: the owner hierarchy has a password"
	// ErrSRKChanged: the storage primary key differs from the one recorded at sealing (the TPM was cleared, or this
	// is another TPM).
	ErrSRKChanged Error = "tpm2: the TPM's storage key changed"
	// ErrBadObject: the TPM refuses to load a stored object (damaged, or sealed under another storage key), or it
	// is not a sealed object of this package.
	ErrBadObject Error = "tpm2: the TPM refused the sealed object"
	// ErrAuthFail: the authorization value is wrong (the TPM counts the failure, KS-21).
	ErrAuthFail Error = "tpm2: wrong authorization value"
	// ErrLockout: the TPM is in dictionary-attack lockout.
	ErrLockout Error = "tpm2: the TPM is in dictionary-attack lockout"
	// ErrTooLarge: a secret or authorization value exceeds the limits of a sealed object.
	ErrTooLarge Error = "tpm2: value too large"
	// ErrAuthValue: the authorization value has a zero byte before a non-zero one. go-tpm v0.9.8 cuts such a value
	// at that zero byte when it computes the HMAC key of a session (fixed upstream after v0.9.8, go-tpm #446), so the
	// TPM would refuse every attempt and count it against the dictionary-attack limit; trailing zero bytes are fine
	// (the TPM removes them as well).
	ErrAuthValue Error = "tpm2: authorization value with an inner zero byte"
)

// RCError is a response code other than success.
type RCError struct {
	Command uint32
	Code    uint32
}

func (e *RCError) Error() string {
	return fmt.Sprintf("tpm2: command 0x%03x failed with response code 0x%03x (%v)", e.Command, e.Code,
		gotpm.TPMRC(e.Code))
}

// Is matches ErrAuthFail (TPM_RC_AUTH_FAIL, TPM_RC_BAD_AUTH, with any session number) and ErrLockout
// (TPM_RC_LOCKOUT).
func (e *RCError) Is(target error) bool {
	rc := gotpm.TPMRC(e.Code)
	switch target {
	case ErrAuthFail:
		return errors.Is(rc, gotpm.TPMRCAuthFail) || errors.Is(rc, gotpm.TPMRCBadAuth)
	case ErrLockout:
		return rc == gotpm.TPMRCLockout
	}
	return false
}

// parameterError reports whether err is a format-one response code that names a parameter.
func parameterError(err error) bool {
	var rc *RCError
	var f1 gotpm.TPMFmt1Error
	if !errors.As(err, &rc) || !errors.As(gotpm.TPMRC(rc.Code), &f1) {
		return false
	}
	p, _ := f1.Parameter()
	return p
}

// sendError carries an error of the transport through go-tpm, so that do can return it unchanged.
type sendError struct{ err error }

func (e *sendError) Error() string { return e.err.Error() }

// conn is the transport as go-tpm sees it: it marks the transport's errors and refuses a response whose frame is
// not one of TPM 2.0 (Part 1 §18), which go-tpm does not check: larger than MaxResponse, a size field other than
// the length, or a response code other than success with a body or with sessions (an error response is the bare
// header with TPM_ST_NO_SESSIONS).
type conn struct{ t Transport }

func (c conn) Send(cmd []byte) ([]byte, error) {
	r, err := c.t.Send(cmd)
	if err != nil {
		return nil, &sendError{err}
	}
	if !frame(r) {
		return nil, &sendError{ErrMalformed}
	}
	return r, nil
}

// frame reports whether r has the frame of a response.
func frame(r []byte) bool {
	const header, noSessions = 10, 0x8001
	if len(r) < header || len(r) > MaxResponse || int(binary.BigEndian.Uint32(r[2:6])) != len(r) {
		return false
	}
	return binary.BigEndian.Uint32(r[6:10]) == 0 || len(r) == header && binary.BigEndian.Uint16(r) == noSessions
}

// maxTries bounds the attempts of a command that the TPM asks to send again.
const maxTries = 4

// do runs one command through go-tpm: f sends it (with fresh sessions on every call). A warning after which the
// command is to be sent again (TPM_RC_RETRY, TPM_RC_YIELDED, TPM_RC_TESTING; libtpms answers TPM_RC_RETRY once to
// the first authorization it counts against the dictionary-attack limit) sends it again, up to maxTries times. The
// error is the transport's own, an *RCError, or ErrMalformed for whatever go-tpm refuses in a response.
func do[R any](cc gotpm.TPMCC, f func(t conn) (*R, error), t Transport) (*R, error) {
	for try := 1; ; try++ {
		r, err := f(conn{t})
		var rc gotpm.TPMRC
		var se *sendError
		switch {
		case err == nil:
			return r, nil
		case errors.As(err, &se):
			return nil, se.err
		case !errors.As(err, &rc):
			return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
		case try < maxTries && (rc == gotpm.TPMRCRetry || rc == gotpm.TPMRCYielded || rc == gotpm.TPMRCTesting):
			continue
		}
		return nil, &RCError{Command: uint32(cc), Code: uint32(rc)}
	}
}
