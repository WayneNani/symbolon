package ctap

import (
	"bytes"
	"context"
	"errors"
	"slices"

	"github.com/WayneNani/symbolon/core/crypto"
)

// Opener returns connections to the connected authenticators (System on Linux, the software authenticator in tests).
type Opener func() ([]Conn, error)

// OpenAll opens every connection of open as an Authenticator. Connections that fail (a U2F-only device, a device
// another client holds) are closed and skipped; none left is ErrNoDevice. The caller closes the result with CloseAll.
func OpenAll(ctx context.Context, open Opener) ([]*Authenticator, error) {
	conns, err := open()
	if err != nil {
		return nil, err
	}
	var out []*Authenticator
	for _, c := range conns {
		a, err := Open(ctx, c)
		if err != nil {
			_ = c.Close()
			continue
		}
		out = append(out, a)
	}
	if len(out) == 0 {
		return nil, ErrNoDevice
	}
	return out, nil
}

// CloseAll closes authenticators.
func CloseAll(auths []*Authenticator) {
	for _, a := range auths {
		_ = a.Close()
	}
}

// Enroll registers a credential for rp on the first authenticator (the caller asks the user to connect only one) and
// evaluates hmac-secret for salt with one assertion right after (SK-4 steps 2–4, PK-3). The PIN is asked once.
func Enroll(ctx context.Context, auths []*Authenticator, rp RP, o *CreationOptions, salt []byte, p Prompt) (
	*Registration, crypto.Secret, error) {
	if len(auths) == 0 {
		return nil, nil, ErrNoDevice
	}
	s := NewSession(auths[0], rp, p)
	defer s.Close()
	r, err := s.Register(ctx, o)
	if err != nil {
		return nil, nil, err
	}
	a, err := s.Assert(ctx, randomBytes(32), r.CredentialID, salt)
	if err != nil {
		return nil, nil, err
	}
	return r, a.PRF, nil
}

// SignIn finds the authenticator that holds one of the credentials of rp in salts (credential id → hmac-secret salt)
// with silent probes and gets an assertion over challenge with that credential's salt (SK-7 steps 3 and 4).
func SignIn(ctx context.Context, auths []*Authenticator, rp RP, challenge []byte, salts map[string][]byte,
	p Prompt) (*Assertion, error) {
	ids := make([][]byte, 0, len(salts))
	for id := range salts {
		ids = append(ids, []byte(id))
	}
	slices.SortFunc(ids, bytes.Compare) // probes do not depend on map order
	for _, a := range auths {
		id, err := a.Find(ctx, rp, ids)
		if errors.Is(err, ErrNoCredential) {
			continue
		}
		if err != nil {
			return nil, err
		}
		return assertOn(ctx, a, rp, challenge, id, salts[string(id)], p)
	}
	return nil, ErrNoCredential
}

func assertOn(ctx context.Context, a *Authenticator, rp RP, challenge, id, salt []byte, p Prompt) (*Assertion,
	error) {
	s := NewSession(a, rp, p)
	defer s.Close()
	return s.Assert(ctx, challenge, id, salt)
}

// Local ceremonies of the desktop app's security-key unlock (07 KS-9, KS-10): no server checks them, so the client
// data carries a random challenge and the user is a random handle.

// localUser is the user name of the dedicated unlock credential.
const localUser = "symbolon-unlock"

// CreateLocal registers a dedicated credential for rp on the first authenticator and evaluates hmac-secret for salt
// (07 KS-9). It returns the credential id and the PRF output.
func CreateLocal(ctx context.Context, auths []*Authenticator, rp RP, salt []byte, p Prompt) ([]byte, crypto.Secret,
	error) {
	if len(auths) == 0 {
		return nil, nil, ErrNoDevice
	}
	s := NewSession(auths[0], rp, p)
	defer s.Close()
	r, err := s.RegisterLocal(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	a, err := s.Assert(ctx, randomBytes(32), r.CredentialID, salt)
	if err != nil {
		return nil, nil, err
	}
	return r.CredentialID, a.PRF, nil
}

// RegisterLocal registers a dedicated credential of the security-key unlock on the session's authenticator
// (07 KS-9): a random challenge and user handle, credProtect level 1 where the key supports it, and exclude, the
// credentials already in the device record, so that one key is not enrolled twice (ErrExcluded). The exclusion is
// checked with silent probes (Find, in chunks the key accepts) instead of an exclusion list in the request.
func (s *Session) RegisterLocal(ctx context.Context, exclude [][]byte) (*Registration, error) {
	_, err := s.a.Find(ctx, s.rp, exclude) // silent probes in chunks of maxCredentialCountInList; none sent if empty
	if err == nil {
		return nil, ErrExcluded
	}
	if !errors.Is(err, ErrNoCredential) {
		return nil, err
	}
	o := &CreationOptions{Challenge: randomBytes(32), UserID: randomBytes(16), UserName: localUser,
		UserDisplayName: localUser, Algorithms: []int{algES256, algEdDSA}, credProtect: credProtectOptional}
	return s.Register(ctx, o)
}

// RegisterProtected registers a credential of rp for user with credProtect level 3 (userVerificationRequired): a
// random challenge and user handle, not discoverable, hmac-secret (spec/16 PQ-1, PQ-1a). ErrCredProtect: the key
// does not support credProtect or does not report level 3 for the new credential.
func (s *Session) RegisterProtected(ctx context.Context, user string) (*Registration, error) {
	if !s.a.info.CredProtect() {
		return nil, ErrCredProtect
	}
	o := &CreationOptions{Challenge: randomBytes(32), UserID: randomBytes(16), UserName: user, UserDisplayName: user,
		Algorithms: []int{algES256, algEdDSA}, credProtect: credProtectRequired}
	r, err := s.Register(ctx, o)
	if err != nil {
		return nil, err
	}
	if r.CredProtect != credProtectRequired {
		return nil, ErrCredProtect
	}
	return r, nil
}

// EvaluateLocal evaluates hmac-secret for salt with the credential of rp on whichever authenticator holds it
// (07 KS-10).
func EvaluateLocal(ctx context.Context, auths []*Authenticator, rp RP, credential, salt []byte, p Prompt) (
	crypto.Secret, error) {
	a, err := SignIn(ctx, auths, rp, randomBytes(32), map[string][]byte{string(credential): salt}, p)
	if err != nil {
		return nil, err
	}
	return a.PRF, nil
}
