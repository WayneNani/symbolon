package vaultapp

import (
	"bytes"
	"context"
	"errors"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/rpid"
	"github.com/WayneNani/symbolon/internal/ctap"
	"github.com/WayneNani/symbolon/internal/keystore"
)

// Security-key unlock (spec/07 KS-9…KS-11, AP 2.3): an alternative to the key store's prompt. While unlocked, the
// app creates a dedicated credential on a FIDO2 security key (internal/ctap; not an authority, not in the account
// log, unknown to the server), derives K_unlock from its hmac-secret output and keeps the platform secret wrapped
// under K_unlock in the device record. Unlocking evaluates hmac-secret again (touch and PIN or built-in
// verification) and unwraps. The key store's copy stays, so either way unlocks.

// Codes of the security-key unlock (BackendErrorCode in ui/src/backend/types.ts).
const (
	// CodePINRequired: the key needs its PIN; the UI asks for it and calls again.
	CodePINRequired Code = "pin-required"
	// CodePINInvalid: the key refused the PIN (or it is too short or too long); the UI asks again.
	CodePINInvalid Code = "pin-invalid"
	// CodeSecurityKey: no key, the wrong key, a blocked PIN, no touch in time, or a key that does not fit.
	CodeSecurityKey Code = "security-key"
)

// securityKeyRecord is the security_key field of the device record (07 KS-9). RPID is the RP ID the credential was
// created for, the account's pinned one at enrolment (RI-2); absent for rpid.Default (records written before
// per-deployment RP IDs, and the default itself).
type securityKeyRecord struct {
	Credential []byte `cbor:"credential"`
	Wrap       []byte `cbor:"wrap"`
	RPID       string `cbor:"rp_id,omitempty"`
}

// relyingParty returns the RP of the enrolled credential. An RP ID that is no valid one (a changed record) is
// CodeInvalid: the key is never asked for it.
func (r *securityKeyRecord) relyingParty() (ctap.RP, error) {
	if r.RPID == "" {
		return ctap.DefaultRP, nil
	}
	rp, err := ctap.NewRP(r.RPID)
	if err != nil {
		return ctap.RP{}, CodeInvalid
	}
	return rp, nil
}

// storedRPID is the record form of an RP ID: absent for rpid.Default.
func storedRPID(id string) string {
	if id == rpid.Default {
		return ""
	}
	return id
}

// SecurityKeyUnlock is getSecurityKey: whether this app can use security keys (Linux, Config.SecurityKeys) and
// whether this device has one enrolled.
type SecurityKeyUnlock struct {
	Available bool `json:"available"`
	Enrolled  bool `json:"enrolled"`
}

// keyPrompt hands the PIN typed in the app's dialog to a ceremony once (SK-6): without a PIN the ceremony stops with
// CodePINRequired, a second request (the key refused the PIN) with CodePINInvalid. The touch hint is the UI's own
// while the call runs.
type keyPrompt struct {
	pin  []byte
	used bool
}

func (p *keyPrompt) PIN(int) ([]byte, error) {
	if len(p.pin) == 0 {
		return nil, CodePINRequired
	}
	if p.used {
		return nil, CodePINInvalid
	}
	p.used = true
	return bytes.Clone(p.pin), nil
}

func (*keyPrompt) Touch() {}

func (p *keyPrompt) wipe() { clear(p.pin) }

// unlockSalt is the hmac-secret salt of the unlock credential: PRFSalt(LABEL("unlock") ‖ authority) (07 KS-9).
func unlockSalt(authority logs.ID) []byte {
	s := crypto.PRFSalt(append(crypto.Label("unlock"), authority[:]...))
	return s[:]
}

// unlockKey is K_unlock = HKDF(prf_out, authority, LABEL("security-key-unlock"), 32).
func unlockKey(prf crypto.Secret, authority logs.ID) crypto.Secret {
	k, err := crypto.HKDF(prf, authority[:], crypto.Label("security-key-unlock"), crypto.KeySize)
	invariant(err) // a constant length
	return k
}

// unlockAD is the associated data of the wrap: {authority, credential: H(credential id)}.
func unlockAD(authority logs.ID, credential []byte) []byte {
	b, err := cbor.Marshal(struct {
		Authority  logs.ID   `cbor:"authority"`
		Credential logs.Hash `cbor:"credential"`
	}{authority, logs.HashOf(credential)})
	invariant(err)
	return b
}

// SecurityKeyStatus reports whether security keys can be used and whether this device has one enrolled.
func (a *App) SecurityKeyStatus() (SecurityKeyUnlock, error) {
	out := SecurityKeyUnlock{Available: a.cfg.SecurityKeys != nil}
	a.mu.Lock()
	defer a.mu.Unlock()
	rec, err := a.loadRecord()
	if errors.Is(err, errNoDevice) {
		return out, nil
	}
	if err != nil {
		return SecurityKeyUnlock{}, err
	}
	out.Enrolled = rec.SecurityKey != nil
	return out, nil
}

// securityKeys opens the connected keys, or CodeUnavailable when this app has no access to them.
func (a *App) securityKeys(ctx context.Context) ([]*ctap.Authenticator, error) {
	if a.cfg.SecurityKeys == nil {
		return nil, CodeUnavailable
	}
	return ctap.OpenAll(ctx, a.cfg.SecurityKeys)
}

// EnrollSecurityKey creates the dedicated credential on the one connected key and stores the wrap of the platform
// secret (07 KS-9). The ceremony waits for the touch outside the app's mutex; the record is written only if the
// same session is still unlocked. Enrolling again replaces the key.
func (a *App) EnrollSecurityKey(ctx context.Context, pin string) error {
	a.mu.Lock()
	s, err := a.session()
	if err != nil {
		a.mu.Unlock()
		return err
	}
	authority, ps := s.rec.Authority, bytes.Clone(s.ps)
	rp, err := ctap.NewRP(s.eng.RPID())
	invariant(err) // the engine's RP ID is checked when the state is decoded or created
	a.mu.Unlock()
	defer clear(ps)
	auths, err := a.securityKeys(ctx)
	if err != nil {
		return err
	}
	defer ctap.CloseAll(auths)
	if len(auths) != 1 {
		return CodeSecurityKey // connect exactly the key to enrol
	}
	p := &keyPrompt{pin: []byte(pin)}
	defer p.wipe()
	cred, prf, err := ctap.CreateLocal(ctx, auths, rp, unlockSalt(authority), p)
	if err != nil {
		return err
	}
	k := unlockKey(prf, authority)
	prf.Wipe()
	wrap, err := crypto.Wrap(k, "platform-secret", unlockAD(authority, cred), ps)
	k.Wipe()
	invariant(err) // a 32-byte key and secret
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.s != s {
		return CodeLocked
	}
	rec := *s.rec
	rec.SecurityKey = &securityKeyRecord{Credential: cred, Wrap: wrap, RPID: storedRPID(rp.ID())}
	if err := a.saveRecord(&rec); err != nil {
		return err
	}
	s.rec = &rec
	return nil
}

// RemoveSecurityKey removes the security-key unlock of this device (07 KS-11); the credential stays on the key.
func (a *App) RemoveSecurityKey() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	s, err := a.session()
	if err != nil {
		return err
	}
	rec := *s.rec
	rec.SecurityKey = nil
	if err := a.saveRecord(&rec); err != nil {
		return err
	}
	s.rec = &rec
	return nil
}

// UnlockWithSecurityKey unlocks with the enrolled security key instead of the key store's prompt (07 KS-10): the
// key's hmac-secret output unwraps the platform secret, the rest is Unlock. A key that does not hold the credential,
// or another output, fails the unwrap (CodeUnlockFailed).
func (a *App) UnlockWithSecurityKey(ctx context.Context, pin string) error {
	a.mu.Lock()
	if a.s != nil {
		a.mu.Unlock()
		return nil
	}
	rec, err := a.loadRecord()
	a.mu.Unlock()
	if err != nil {
		return err
	}
	if rec.SecurityKey == nil {
		return CodeInvalid
	}
	ps, err := a.unwrapWithKey(ctx, rec, pin)
	if err != nil {
		return err
	}
	a.mu.Lock()
	if a.s != nil {
		a.mu.Unlock()
		ps.Wipe()
		return nil
	}
	err = a.finishUnlock(ctx, rec, ps)
	a.mu.Unlock()
	if err != nil {
		return err
	}
	a.cfg.OnLock(Unlocked)
	return nil
}

// unwrapWithKey evaluates the unlock credential and opens the wrap of the platform secret.
func (a *App) unwrapWithKey(ctx context.Context, rec *record, pin string) (crypto.Secret, error) {
	rp, err := rec.SecurityKey.relyingParty()
	if err != nil {
		return nil, err
	}
	auths, err := a.securityKeys(ctx)
	if err != nil {
		return nil, err
	}
	defer ctap.CloseAll(auths)
	p := &keyPrompt{pin: []byte(pin)}
	defer p.wipe()
	prf, err := ctap.EvaluateLocal(ctx, auths, rp, rec.SecurityKey.Credential, unlockSalt(rec.Authority), p)
	if err != nil {
		return nil, err
	}
	k := unlockKey(prf, rec.Authority)
	prf.Wipe()
	defer k.Wipe()
	ps, err := crypto.Unwrap(k, "platform-secret", unlockAD(rec.Authority, rec.SecurityKey.Credential),
		rec.SecurityKey.Wrap)
	if err != nil {
		return nil, CodeUnlockFailed
	}
	if len(ps) != keystore.SecretSize {
		ps.Wipe()
		return nil, keystore.ErrCorrupt
	}
	return ps, nil
}

// securityKeyCodes maps the errors of internal/ctap to the codes of the contract.
var securityKeyCodes = []struct {
	err  error
	code Code
}{
	{ctap.ErrPINPolicy, CodePINInvalid},
	{ctap.ErrNoDevice, CodeSecurityKey},
	{ctap.ErrNoCredential, CodeSecurityKey},
	{ctap.ErrNoHMACSecret, CodeSecurityKey},
	{ctap.ErrNoUV, CodeSecurityKey},
	{ctap.ErrPINBlocked, CodeSecurityKey},
	{ctap.ErrPINAuthBlocked, CodeSecurityKey},
	{ctap.ErrUVBlocked, CodeSecurityKey},
	{ctap.ErrExcluded, CodeSecurityKey},
	{ctap.ErrDenied, CodeSecurityKey},
	{ctap.ErrTimeout, CodeSecurityKey},
	{ctap.ErrResponse, CodeSecurityKey},
	{ctap.ErrDevice, CodeSecurityKey},
	{ctap.ErrBrokerUnavailable, CodeSecurityKey},
	{ctap.ErrCommand, CodeSecurityKey},
	{ctap.ErrUVEnforced, CodeSecurityKey},
	{ctap.ErrNoUVSeparation, CodeSecurityKey},
	{ctap.ErrUnsupported, CodeUnavailable},
}
