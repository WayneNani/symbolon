package vaultapp

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/rpid"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/ctap"
	"github.com/WayneNani/symbolon/internal/ctap/attestation"
	"github.com/WayneNani/symbolon/internal/keystore"
)

// Security-key unlock (spec/07 KS-9…KS-11, KS-14, AP 2.3). While unlocked, the app creates a dedicated credential on
// a FIDO2 security key (internal/ctap; not an authority, not in the account log, unknown to the server), derives
// K_unlock from its hmac-secret output and keeps the platform secret wrapped under K_unlock in the device record, one
// entry per key (at most 4). Unlocking finds the key that holds one of the credentials with silent probes and
// evaluates hmac-secret again (touch and PIN or built-in verification). The key store's copy stays until the user
// deletes it (KS-11); then the device's key store is "security-key" (KS-14) and only the keys open it.

// Codes of the security-key unlock (BackendErrorCode in ui/src/backend/types.ts).
const (
	// CodePINRequired: the key needs its PIN; the UI asks for it and calls again.
	CodePINRequired Code = "pin-required"
	// CodePINInvalid: the key refused the PIN (or it is too short or too long); the UI asks again.
	CodePINInvalid Code = "pin-invalid"
	// CodeSecurityKey: no key, the wrong key, a blocked PIN, no touch in time, or a key that does not fit.
	CodeSecurityKey Code = "security-key"
	// CodeKeyUnsuitable: the key failed 07 KS-14c 1 or 2 (no hmac-secret, no PIN and no built-in verification, the
	// same output with and without verification, or an output that is not stable); it is refused.
	CodeKeyUnsuitable Code = "security-key-unsuitable"
	// CodeKeyEnrolled: the connected key already unlocks this device.
	CodeKeyEnrolled Code = "security-key-enrolled"
	// CodeLastKey: the last key of a device without a key store copy cannot be removed (07 KS-14b).
	CodeLastKey Code = "security-key-last"
	// CodeKeyNotEnrolled: the connected key holds none of this device's credentials ("this security key does not
	// unlock this device", 07 KS-10).
	CodeKeyNotEnrolled Code = "security-key-unknown"
	// CodeKeyUnchecked: a key enrolled before the checks of KS-14c existed cannot become the only way in; remove it
	// and add it again (07 KS-11).
	CodeKeyUnchecked Code = "security-key-unchecked"
	// CodeKeyBusy: another security-key ceremony of this app is running.
	CodeKeyBusy Code = "security-key-busy"
	// CodeBrokerUnavailable: inside the Flatpak the FIDO device broker is not installed or does not answer
	// (27 HB-5, HB-6); the UI names the installation and the emergency path.
	CodeBrokerUnavailable Code = "security-key-broker"
)

// Limits of 07 KS-9.
const (
	// maxKeys is the number of keys of one device.
	maxKeys = 4
	// maxKeyEntries bounds the entries of the record (an anchor and an authority entry of one key, KS-14f).
	maxKeyEntries = 8
	// keyStoreKeys is the key store of a device whose platform secret exists at rest only in the wraps (KS-14a).
	keyStoreKeys = "security-key"
	// fileKeyChecks is the sealed copy of the entries' checks (KS-9).
	fileKeyChecks = "security-keys"
	aaguidSize    = 16
)

// keyCheck is the result of 07 KS-14c for a key at enrolment: Passed only if all three checks passed (3 is the local
// attestation check of 05 SK-4a against Config.Attestation). A desktop device stays "software" today either way
// (KS-4).
type keyCheck struct {
	Passed bool   `cbor:"passed"`
	AAGUID []byte `cbor:"aaguid"`
}

func (c keyCheck) equal(o keyCheck) bool {
	return c.Passed == o.Passed && bytes.Equal(c.AAGUID, o.AAGUID)
}

// securityKeyRecord is one entry of the device record (07 KS-9). RPID is the RP ID the credential was created for,
// the account's pinned one at enrolment (RI-2); absent for rpid.Default. Authority is set for the entry of a passkey
// authority (KS-13), absent for a dedicated credential. Check is present in a record of version 2; the single entry
// of a version 1 record has none (an older app reads that record), its check is only in the sealed copy.
type securityKeyRecord struct {
	Credential []byte    `cbor:"credential"`
	Wrap       []byte    `cbor:"wrap"`
	RPID       string    `cbor:"rp_id,omitempty"`
	Authority  *logs.ID  `cbor:"authority,omitempty"`
	Check      *keyCheck `cbor:"check,omitempty"`
}

// id is the entry's id in the UI: the hex hash of its credential id.
func (r *securityKeyRecord) id() string {
	h := logs.HashOf(r.Credential)
	return hex.EncodeToString(h[:])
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

// keys returns the entries of the record: security_keys, or the single security_key of a version 1 record.
func (r *record) keys() []securityKeyRecord {
	if r.SecurityKey != nil {
		return []securityKeyRecord{*r.SecurityKey}
	}
	return r.SecurityKeys
}

// setKeys stores list with the checks of checks. A version 1 record with at most one entry and a key store keeps
// that form, so an older app still reads it (07 KS-9); otherwise the record becomes version 2 for good.
func (r *record) setKeys(list []securityKeyRecord, checks map[logs.Hash]keyCheck) {
	r.SecurityKey, r.SecurityKeys = nil, nil
	authority := slices.ContainsFunc(list, func(e securityKeyRecord) bool { return e.Authority != nil })
	if r.V == recordVersion && len(list) <= 1 && r.KeyStore != keyStoreKeys && !authority {
		if len(list) == 1 {
			e := list[0]
			e.Check = nil
			r.SecurityKey = &e
		}
		return
	}
	r.V = recordVersionKeys
	r.SecurityKeys = make([]securityKeyRecord, len(list))
	for i, e := range list {
		c, ok := checks[logs.HashOf(e.Credential)]
		if !ok {
			invariant(errKeysEdited) // checkKeys and the enrolment give every entry its check
		}
		e.Check = &c
		r.SecurityKeys[i] = e
	}
}

// validKeys checks the security-key fields of a decoded record (07 KS-9, KS-14a).
func (r *record) validKeys() bool {
	if r.V == recordVersion {
		return r.SecurityKeys == nil && r.KeyStore != keyStoreKeys &&
			(r.SecurityKey == nil || r.SecurityKey.Check == nil && r.SecurityKey.Authority == nil)
	}
	if r.SecurityKey != nil || len(r.SecurityKeys) > maxKeyEntries {
		return false
	}
	if r.KeyStore == keyStoreKeys && (len(r.SecurityKeys) == 0 || r.StoreID != "") {
		return false
	}
	seen := map[string]bool{}
	for _, e := range r.SecurityKeys {
		if e.Check == nil || len(e.Check.AAGUID) != aaguidSize || len(e.Credential) == 0 || seen[string(e.Credential)] {
			return false
		}
		seen[string(e.Credential)] = true
	}
	return true
}

// SecurityKeyUnlock is getSecurityKey: whether this app can use security keys (Linux, Config.SecurityKeys), the
// keys of this device and its key store.
type SecurityKeyUnlock struct {
	Available bool `json:"available"`
	Enrolled  bool `json:"enrolled"`
	// Keys are the keys that unlock this device.
	Keys []SecurityKeyView `json:"keys"`
	// KeyStoreCopy: the key store still holds the platform secret (KS-11); false for the store "security-key".
	KeyStoreCopy bool `json:"keyStoreCopy"`
	// Max is the number of keys a device can hold.
	Max int `json:"max"`
	// SetupPending: the device was set up with keys and its account may not be at the server yet (05 §1.1 step 6);
	// the next unlock with a key completes it.
	SetupPending bool `json:"setupPending"`
	// SetupRefused: the last attempt was refused (CodeSetupRefused); CancelSetup discards the setup.
	SetupRefused bool `json:"setupRefused"`
	// AuthorityPending: a key of this device set up with keys is not a passkey authority of the account yet and the
	// user did not keep it a lock of this device only (05 §1.1 step 7); the app offers RegisterKeyAuthority. Known only
	// while unlocked.
	AuthorityPending bool `json:"authorityPending"`
}

// SecurityKeyView is one key of the device.
type SecurityKeyView struct {
	ID string `json:"id"`
	// AAGUID is the key's model id in hex (zero for keys that hide it, and for keys enrolled before it was kept).
	AAGUID string `json:"aaguid"`
	// Authority: the key is a passkey authority of the account as well (KS-13).
	Authority bool `json:"authority"`
	// Model is the model name of a key whose attestation was confirmed at enrolment (05 SK-4a), else ""; known only
	// while unlocked.
	Model string `json:"model"`
	// Unchecked: the key was enrolled before the checks of KS-14c (it cannot become the only way in); known only
	// while unlocked.
	Unchecked bool `json:"unchecked"`
	// CanRegister: the key can become a passkey authority of the account (RegisterKeyAuthority, 07 KS-13a); known
	// only while unlocked.
	CanRegister bool `json:"canRegister"`
	// DeviceOnly: the user keeps the key a lock of this device only (DeclineKeyAuthority, 05 §1.1 step 1); known only
	// while unlocked.
	DeviceOnly bool `json:"deviceOnly"`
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

// challenge is the random challenge of a local ceremony: no server checks it.
func challenge() []byte {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // crypto/rand never fails (Go >= 1.24)
	return b
}

// SecurityKeyStatus reports whether security keys can be used and which keys unlock this device.
func (a *App) SecurityKeyStatus() (SecurityKeyUnlock, error) {
	out := SecurityKeyUnlock{Available: a.cfg.SecurityKeys != nil, Keys: []SecurityKeyView{}, Max: maxKeys}
	a.mu.Lock()
	defer a.mu.Unlock()
	rec, err := a.loadRecord()
	if errors.Is(err, errNoDevice) {
		return out, nil
	}
	if err != nil {
		return SecurityKeyUnlock{}, err
	}
	s := a.s
	for _, e := range rec.keys() {
		v := SecurityKeyView{ID: e.id(), Authority: e.Authority != nil}
		// The model only from the sealed copy, while unlocked: the record is not checked before the unlock.
		if s != nil {
			h := logs.HashOf(e.Credential)
			if s.paired(h) {
				continue // the key's authority entry stands for it (KS-14f)
			}
			c := s.checks[h]
			v.AAGUID = hex.EncodeToString(c.AAGUID)
			if c.Passed {
				v.Model = a.cfg.Attestation.Model(c.AAGUID)
			}
			v.Unchecked = s.unchecked[h]
			v.DeviceOnly = s.deviceOnly[h]
			v.CanRegister = s.registrable(e) == nil
			out.AuthorityPending = out.AuthorityPending || v.CanRegister && !v.DeviceOnly && rec.KeyStore == keyStoreKeys
		}
		out.Keys = append(out.Keys, v)
	}
	out.Enrolled = len(out.Keys) > 0
	out.KeyStoreCopy = rec.KeyStore != keyStoreKeys
	out.SetupPending = a.pendingSetup()
	out.SetupRefused = out.SetupPending && a.setupWasRefused()
	return out, nil
}

// securityKeys opens the connected keys, or CodeUnavailable when this app has no access to them.
func (a *App) securityKeys(ctx context.Context) ([]*ctap.Authenticator, error) {
	if a.cfg.SecurityKeys == nil {
		return nil, CodeUnavailable
	}
	return ctap.OpenAll(ctx, a.cfg.SecurityKeys)
}

// EnrollSecurityKey adds the one connected key as a way to unlock this device (07 KS-9, KS-14c): a dedicated
// credential, the measurement and a probe unlock in one ceremony (four touches, the PIN once, KS-14e). The ceremony
// runs outside the app's mutex; the record is written only if the same session is still unlocked.
func (a *App) EnrollSecurityKey(ctx context.Context, pin string) error {
	a.mu.Lock()
	s, err := a.session()
	if err != nil {
		a.mu.Unlock()
		return err
	}
	if s.keyCount() >= maxKeys || len(s.rec.keys()) >= maxKeyEntries {
		a.mu.Unlock()
		return CodeInvalid
	}
	ctx, end, err := a.beginKeyCeremony(ctx)
	if err != nil {
		a.mu.Unlock()
		return err
	}
	authority, ps := s.rec.Authority, bytes.Clone(s.ps)
	entries := s.rec.keys()
	rp, err := ctap.NewRP(s.eng.RPID())
	invariant(err) // the engine's RP ID is checked when the state is decoded or created
	a.mu.Unlock()
	e, check, err := a.enrolConnected(ctx, rp, authority, ps, entries, pin)
	clear(ps)
	end()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.s != s {
		return CodeLocked // the lock cancelled the ceremony, or came after it: nothing is written
	}
	if err != nil {
		return err
	}
	checks := maps.Clone(s.checks)
	checks[logs.HashOf(e.Credential)] = check
	// The sealed copy first (a superset is harmless, checkKeys prunes it), then the record.
	if err := s.saveKeyChecks(checks); err != nil {
		return err
	}
	rec := *s.rec
	rec.setKeys(append(slices.Clone(s.rec.keys()), *e), checks)
	if err := a.saveRecord(&rec); err != nil {
		return err
	}
	s.rec, s.checks = &rec, checks
	return nil
}

// enrolConnected runs the enrolment on the one connected key; the credentials of entries are excluded.
func (a *App) enrolConnected(ctx context.Context, rp ctap.RP, authority logs.ID, ps crypto.Secret,
	entries []securityKeyRecord, pin string) (*securityKeyRecord, keyCheck, error) {
	exclude := make([][]byte, len(entries))
	for i, e := range entries {
		exclude[i] = e.Credential
	}
	auths, err := a.securityKeys(ctx)
	if err != nil {
		return nil, keyCheck{}, err
	}
	defer ctap.CloseAll(auths)
	if len(auths) != 1 {
		return nil, keyCheck{}, CodeSecurityKey // connect exactly the key to add
	}
	return enrolKey(ctx, auths[0], rp, authority, ps, exclude, pin, a.attestCheck)
}

// attestCheck is the local attestation check of a new credential (05 SK-4a): true when the origin is confirmed.
func (a *App) attestCheck(att ctap.Attestation) bool {
	return a.cfg.Attestation.Check(attestation.Statement{Fmt: att.Fmt, AttStmt: att.Statement, AuthData: att.AuthData,
		ClientDataHash: att.ClientDataHash}, a.cfg.Clock.Now()).Confirmed
}

// beginKeyCeremony starts a ceremony of the unlocked session: one at a time, and the lock cancels it (07 KS-5,
// KS-14e: the PIN hash goes with the session's Close). end must be called without a.mu; a.mu is held here.
func (a *App) beginKeyCeremony(ctx context.Context) (context.Context, func(), error) {
	if a.keyCancel != nil {
		return nil, nil, CodeKeyBusy
	}
	c, cancel := context.WithCancel(ctx)
	a.keyCancel = cancel
	return c, func() {
		cancel()
		a.mu.Lock()
		a.keyCancel = nil
		a.mu.Unlock()
	}, nil
}

// keyCount is the number of keys of the device: its entries, without the authority entries whose anchor on the same
// key is still in the record (KS-14f).
func (s *session) keyCount() int {
	n := len(s.rec.keys())
	for _, e := range s.rec.keys() {
		if s.anchorOf(logs.HashOf(e.Credential)) != nil {
			n--
		}
	}
	return n
}

// anchorOf returns the anchor entry of the authority entry with credential hash e on the same key while the anchor is
// in the record, else nil. Without a pair, h is the zero hash, which no credential has.
func (s *session) anchorOf(e logs.Hash) *securityKeyRecord {
	h := s.anchors[e]
	for _, x := range s.rec.keys() {
		if logs.HashOf(x.Credential) == h {
			return &x
		}
	}
	return nil
}

// paired reports whether h is the anchor of an authority entry in the record.
func (s *session) paired(h logs.Hash) bool {
	for _, e := range s.rec.keys() {
		if a := s.anchorOf(logs.HashOf(e.Credential)); a != nil && logs.HashOf(a.Credential) == h {
			return true
		}
	}
	return false
}

// enrolKey is the enrolment ceremony of one key on one connection (07 KS-9, KS-14c 1 and 2): the dedicated
// credential, its UV output, the measurement without UV, the wrap, and a second UV evaluation that opens the wrap
// (the output is stable). A key that fails is CodeKeyUnsuitable and leaves nothing in the record.
func enrolKey(ctx context.Context, auth *ctap.Authenticator, rp ctap.RP, authority logs.ID, ps crypto.Secret,
	exclude [][]byte, pin string, attest func(ctap.Attestation) bool) (*securityKeyRecord, keyCheck, error) {
	info := auth.Info()
	if !info.Suitable() {
		return nil, keyCheck{}, CodeKeyUnsuitable
	}
	p := &keyPrompt{pin: []byte(pin)}
	defer p.wipe()
	s := ctap.NewSession(auth, rp, p)
	defer s.Close()
	reg, err := s.RegisterLocal(ctx, exclude)
	if err != nil {
		return nil, keyCheck{}, err
	}
	salt := unlockSalt(authority)
	first, err := s.Assert(ctx, challenge(), reg.CredentialID, salt)
	if err != nil {
		return nil, keyCheck{}, err
	}
	defer first.PRF.Wipe()
	// A key that enforces verification passes the second check as well (KS-14c).
	if err := s.MeasureUV(ctx, reg.CredentialID, salt, first.PRF); !errors.Is(err, ctap.ErrUVEnforced) && err != nil {
		return nil, keyCheck{}, err
	}
	ad := unlockAD(authority, reg.CredentialID)
	k := unlockKey(first.PRF, authority)
	wrap, err := crypto.Wrap(k, "platform-secret", ad, ps)
	k.Wipe()
	invariant(err) // a 32-byte key and secret
	second, err := s.Assert(ctx, challenge(), reg.CredentialID, salt)
	if err != nil {
		return nil, keyCheck{}, err
	}
	k = unlockKey(second.PRF, authority)
	second.PRF.Wipe()
	got, err := crypto.Unwrap(k, "platform-secret", ad, wrap) // authenticated: it opens only to ps
	k.Wipe()
	got.Wipe()
	if err != nil {
		return nil, keyCheck{}, CodeKeyUnsuitable // the output with verification is not stable
	}
	// Checks 1 and 2 passed (else the enrolment stopped); passed records check 3, the attestation (KS-14c).
	check := keyCheck{Passed: attest(reg.Attestation), AAGUID: make([]byte, aaguidSize)}
	copy(check.AAGUID, reg.AAGUID)
	return &securityKeyRecord{Credential: reg.CredentialID, Wrap: wrap, RPID: storedRPID(rp.ID())}, check, nil
}

// RemoveSecurityKey removes one key from this device (07 KS-11); the credential stays on the key. The last key of a
// device without a key store copy stays (KS-14b): it goes only with the device.
func (a *App) RemoveSecurityKey(id string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	s, err := a.session()
	if err != nil {
		return err
	}
	entries := s.rec.keys()
	i := slices.IndexFunc(entries, func(e securityKeyRecord) bool { return e.id() == id })
	if i < 0 {
		return CodeNotFound
	}
	if s.rec.KeyStore == keyStoreKeys && s.keyCount() == 1 {
		return CodeLastKey
	}
	// A key goes with both of its entries: the authority entry and its anchor (KS-14f).
	drop := map[logs.Hash]bool{logs.HashOf(entries[i].Credential): true}
	for _, e := range entries {
		a := s.anchorOf(logs.HashOf(e.Credential))
		if a == nil {
			continue
		}
		ha, he := logs.HashOf(a.Credential), logs.HashOf(e.Credential)
		if drop[ha] || drop[he] {
			drop[ha], drop[he] = true, true
		}
	}
	rec := *s.rec
	rec.setKeys(slices.DeleteFunc(slices.Clone(entries), func(e securityKeyRecord) bool {
		return drop[logs.HashOf(e.Credential)]
	}), s.checks)
	// The record first, then the sealed copy (a superset left by a crash is pruned at the next unlock).
	if err := a.saveRecord(&rec); err != nil {
		return err
	}
	s.rec = &rec
	return s.pruneKeyChecks()
}

// RemoveKeyStoreCopy deletes the key store's copy of the platform secret once the device has a security key
// (07 KS-11, KS-14d). First one of the device's keys must open it with verification (KS-10, the same platform
// secret), and every key must have passed the checks of KS-14c; then the key store item is deleted (a missing item
// is no error), and only then the record switches to the key store "security-key". A crash or a lock in between
// leaves the old record, which the keys still open, and the call can be repeated. storage stays (DV-4). The key
// store's dialog and the touch run outside the app's mutex; the lock cancels them.
func (a *App) RemoveKeyStoreCopy(ctx context.Context, pin string) error {
	a.mu.Lock()
	s, err := a.session()
	if err != nil {
		a.mu.Unlock()
		return err
	}
	if s.rec.KeyStore == keyStoreKeys {
		a.mu.Unlock()
		return nil
	}
	if len(s.rec.keys()) == 0 || a.cfg.Store == nil || a.cfg.Store.Kind() != s.rec.KeyStore {
		a.mu.Unlock()
		return CodeInvalid
	}
	if len(s.unchecked) > 0 {
		a.mu.Unlock()
		return CodeKeyUnchecked
	}
	ctx, end, err := a.beginKeyCeremony(ctx)
	if err != nil {
		a.mu.Unlock()
		return err
	}
	rec, ps, store := s.rec, bytes.Clone(s.ps), a.cfg.Store
	a.mu.Unlock()
	got, _, err := a.unwrapWithKey(ctx, rec, pin)
	if err == nil {
		same := hmac.Equal(got, ps)
		got.Wipe()
		if !same {
			err = CodeUnlockFailed // cannot happen with an authenticated wrap of this device
		}
	}
	clear(ps)
	if err == nil {
		err = store.Delete(ctx, rec.StoreID)
	}
	end()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.s != s {
		return CodeLocked
	}
	if err != nil {
		return err
	}
	next := *s.rec
	next.KeyStore, next.StoreID = keyStoreKeys, ""
	next.setKeys(s.rec.keys(), s.checks)
	if err := a.saveRecord(&next); err != nil {
		return err
	}
	s.rec = &next
	return nil
}

// UnlockWithSecurityKey unlocks with one of the device's keys instead of the key store's prompt (07 KS-10): silent
// probes find the key that holds an entry's credential, its hmac-secret output unwraps the platform secret, the
// rest is Unlock. A key that holds none of them, or another output, fails (CodeSecurityKey, CodeUnlockFailed).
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
	if len(rec.keys()) == 0 {
		return CodeInvalid
	}
	ps, used, err := a.unwrapWithKey(ctx, rec, pin)
	if err != nil {
		return err
	}
	defer a.tellLock()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.s != nil {
		ps.Wipe()
		return nil
	}
	// The record may have changed while the key waited (an unlock, a change of the keys, a lock): open the current
	// one only if it is the one the key opened.
	if cur, err := a.loadRecord(); err != nil || !sameRecord(cur, rec) {
		ps.Wipe()
		return CodeChanged
	}
	return a.unlocking(ctx, func(ctx context.Context) error {
		if err := a.finishUnlock(ctx, rec, ps); err != nil {
			return err
		}
		a.s.dropAnchor(used)
		return nil
	})
}

// dropAnchor removes the anchor entry of the key whose authority entry just unlocked the device (07 KS-14f): only
// after such an unlock, never earlier. The record first, then the sealed copy (a superset is pruned at the next
// unlock). A failed write keeps the anchor; the next unlock with the authority entry removes it.
func (s *session) dropAnchor(credential []byte) {
	// credential is an entry of s.rec: it opened the record that this session restored (UnlockWithSecurityKey).
	anchor := s.anchorOf(logs.HashOf(credential))
	if anchor == nil {
		return
	}
	rec := *s.rec
	rec.setKeys(slices.DeleteFunc(slices.Clone(s.rec.keys()), func(e securityKeyRecord) bool {
		return bytes.Equal(e.Credential, anchor.Credential)
	}), s.checks)
	if s.app.saveRecord(&rec) != nil {
		return
	}
	s.rec = &rec
	_ = s.pruneKeyChecks() // a superset left by a failed write is pruned at the next unlock
}

// unwrapWithKey finds the connected key that holds one of the record's credentials, evaluates it and opens the
// entry's wrap of the platform secret; it returns the credential that opened it. The authority entries are tried
// first, so that a key holding an authority entry and its anchor opens with the authority entry (KS-14f), then per RP
// ID; an entry with an invalid RP ID never reaches a key.
func (a *App) unwrapWithKey(ctx context.Context, rec *record, pin string) (crypto.Secret, []byte, error) {
	type group struct {
		rp        string
		authority bool
	}
	groups := map[group]map[string][]byte{}
	var order []group
	salt := unlockSalt(rec.Authority)
	for _, e := range rec.keys() {
		rp, err := e.relyingParty()
		if err != nil {
			continue
		}
		g := group{rp.ID(), e.Authority != nil}
		if groups[g] == nil {
			groups[g] = map[string][]byte{}
			order = append(order, g)
		}
		groups[g][string(e.Credential)] = salt
	}
	if len(order) == 0 {
		return nil, nil, CodeInvalid
	}
	slices.SortFunc(order, func(x, y group) int {
		if x.authority != y.authority {
			if x.authority {
				return -1
			}
			return 1
		}
		return strings.Compare(x.rp, y.rp)
	})
	auths, err := a.securityKeys(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer ctap.CloseAll(auths)
	p := &keyPrompt{pin: []byte(pin)}
	defer p.wipe()
	for _, g := range order {
		rp, err := ctap.NewRP(g.rp)
		invariant(err) // relyingParty accepted it
		as, err := ctap.SignIn(ctx, auths, rp, challenge(), groups[g], p)
		if errors.Is(err, ctap.ErrNoCredential) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		ps, err := openWrap(rec, as)
		return ps, as.CredentialID, err
	}
	return nil, nil, CodeKeyNotEnrolled
}

// sameRecord compares two records by their encoding.
func sameRecord(a, b *record) bool {
	x, _ := cbor.Marshal(a) // fixed types always encode
	y, _ := cbor.Marshal(b)
	return bytes.Equal(x, y)
}

// openWrap opens the wrap of the entry whose credential signed as.
func openWrap(rec *record, as *ctap.Assertion) (crypto.Secret, error) {
	defer as.PRF.Wipe()
	entries := rec.keys()
	i := slices.IndexFunc(entries, func(e securityKeyRecord) bool { return bytes.Equal(e.Credential, as.CredentialID) })
	if i < 0 {
		return nil, ctap.ErrResponse // SignIn returns only a credential it asked for
	}
	k := unlockKey(as.PRF, rec.Authority)
	defer k.Wipe()
	ps, err := crypto.Unwrap(k, "platform-secret", unlockAD(rec.Authority, entries[i].Credential), entries[i].Wrap)
	if err != nil {
		return nil, CodeUnlockFailed
	}
	if len(ps) != keystore.SecretSize {
		ps.Wipe()
		return nil, keystore.ErrCorrupt
	}
	return ps, nil
}

// errKeysEdited: an entry of the record has no check in the sealed copy, or another one (a record edited at rest).
var errKeysEdited = fmt.Errorf("%w: the security keys of the device record do not match the client state",
	account.ErrSaved)

// keyCheckEntry is one entry of the sealed copy of the checks (07 KS-9). Unchecked marks the entry of a key enrolled
// before the checks of KS-14c existed (its zero check is not a result).
type keyCheckEntry struct {
	Credential logs.Hash `cbor:"credential"`
	Check      keyCheck  `cbor:"check"`
	Unchecked  bool      `cbor:"unchecked,omitempty"`
	// Anchor is set on the entry of a passkey authority (07 KS-13a): the anchor credential that one silent probe found
	// on the same key (KS-14f); the authority entry took its check.
	Anchor *logs.Hash `cbor:"anchor,omitempty"`
	// DeviceOnly marks an anchor that the user keeps a lock of this device only (05 §1.1 step 1, KS-14f).
	DeviceOnly bool `cbor:"device_only,omitempty"`
}

// keyMarks are the marks of the sealed copy besides the checks.
type keyMarks struct {
	unchecked  map[logs.Hash]bool
	anchors    map[logs.Hash]logs.Hash // authority entry → its anchor on the same key
	deviceOnly map[logs.Hash]bool
}

func newKeyMarks() keyMarks {
	return keyMarks{map[logs.Hash]bool{}, map[logs.Hash]logs.Hash{}, map[logs.Hash]bool{}}
}

func (s *session) marks() keyMarks { return keyMarks{s.unchecked, s.anchors, s.deviceOnly} }

func (s *session) keyChecksAD() []byte { return keyChecksAD(s.rec.Authority) }

func keyChecksAD(holder logs.ID) []byte {
	ad, _ := cbor.Marshal(struct {
		Holder  logs.ID `cbor:"holder"`
		File    string  `cbor:"file"`
		Counter uint64  `cbor:"counter"`
	}{holder, fileKeyChecks, 0})
	return ad
}

// loadKeyChecks reads the sealed copy; found is false when the file does not exist.
func (s *session) loadKeyChecks() (checks map[logs.Hash]keyCheck, found bool, err error) {
	m := newKeyMarks()
	s.unchecked, s.anchors, s.deviceOnly = m.unchecked, m.anchors, m.deviceOnly
	raw, err := s.app.files().Load(fileKeyChecks)
	if errors.Is(err, sync.ErrNotFound) {
		return map[logs.Hash]keyCheck{}, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var list []keyCheckEntry
	pt, err := crypto.CAEADOpen(s.sk, "client-state", s.keyChecksAD(), raw)
	if err == nil {
		err = cbor.Unmarshal(pt, &list)
	}
	if err != nil || len(list) > maxKeyEntries {
		return nil, false, sync.ErrState
	}
	checks = map[logs.Hash]keyCheck{}
	for _, e := range list {
		checks[e.Credential] = e.Check
		if e.Unchecked {
			s.unchecked[e.Credential] = true
		}
		if e.Anchor != nil {
			s.anchors[e.Credential] = *e.Anchor
		}
		if e.DeviceOnly {
			s.deviceOnly[e.Credential] = true
		}
	}
	return checks, true, nil
}

// saveKeyChecks writes the sealed copy, sorted by credential hash.
func (s *session) saveKeyChecks(checks map[logs.Hash]keyCheck) error {
	return s.app.files().Save(fileKeyChecks, sealKeyChecks(s.sk, s.rec.Authority, checks, s.marks()))
}

// sealKeyChecks seals the copy of the checks under the state key, sorted by credential hash.
func sealKeyChecks(sk crypto.Secret, holder logs.ID, checks map[logs.Hash]keyCheck, m keyMarks) []byte {
	list := make([]keyCheckEntry, 0, len(checks))
	for h, c := range checks {
		e := keyCheckEntry{Credential: h, Check: c, Unchecked: m.unchecked[h], DeviceOnly: m.deviceOnly[h]}
		if a, ok := m.anchors[h]; ok {
			e.Anchor = &a
		}
		list = append(list, e)
	}
	slices.SortFunc(list, func(a, b keyCheckEntry) int { return bytes.Compare(a.Credential[:], b.Credential[:]) })
	b, _ := cbor.Marshal(list) // fixed types always encode
	ct, _ := crypto.CAEADSeal(sk, "client-state", keyChecksAD(holder), b)
	return ct
}

// pruneKeyChecks keeps only the checks of the record's entries.
func (s *session) pruneKeyChecks() error {
	keep := map[logs.Hash]keyCheck{}
	for _, e := range s.rec.keys() {
		h := logs.HashOf(e.Credential)
		if c, ok := s.checks[h]; ok {
			keep[h] = c
		}
	}
	gone := func(h logs.Hash) bool { _, ok := keep[h]; return !ok }
	maps.DeleteFunc(s.unchecked, func(h logs.Hash, _ bool) bool { return gone(h) })
	maps.DeleteFunc(s.deviceOnly, func(h logs.Hash, _ bool) bool { return gone(h) })
	maps.DeleteFunc(s.anchors, func(h, a logs.Hash) bool { return gone(h) || gone(a) })
	s.checks = keep
	return s.saveKeyChecks(keep)
}

// checkKeys compares the record's entries with the sealed copy after the unlock (07 KS-9): an entry of a version 2
// record must be in the copy with the same check, else the unlock stops. The single entry of a version 1 record
// (which an older app may have written) gets a zero check when the copy lacks it. Checks of entries no longer in the
// record are dropped.
func (s *session) checkKeys() error {
	checks, found, err := s.loadKeyChecks()
	if err != nil {
		return err
	}
	entries := s.rec.keys()
	if !found && len(entries) == 0 {
		s.checks = checks
		return nil
	}
	dirty := !found || len(checks) != len(entries)
	for _, e := range entries {
		h := logs.HashOf(e.Credential)
		c, ok := checks[h]
		switch {
		case e.Check != nil && (!ok || !c.equal(*e.Check)): // version 2 (every entry has a check, validKeys): also
			// a version 2 record with entries but no copy
			return errKeysEdited
		case !ok:
			checks[h] = keyCheck{AAGUID: make([]byte, aaguidSize)}
			s.unchecked[h] = true
			dirty = true
		}
	}
	s.checks = checks
	if dirty {
		return s.pruneKeyChecks()
	}
	return nil
}

// securityKeyCodes maps the errors of internal/ctap to the codes of the contract.
var securityKeyCodes = []struct {
	err  error
	code Code
}{
	{ctap.ErrPINPolicy, CodePINInvalid},
	{ctap.ErrNoDevice, CodeSecurityKey},
	{ctap.ErrNoCredential, CodeSecurityKey},
	{ctap.ErrNoHMACSecret, CodeKeyUnsuitable},
	{ctap.ErrNoUV, CodeSecurityKey},
	{ctap.ErrPINBlocked, CodeSecurityKey},
	{ctap.ErrPINAuthBlocked, CodeSecurityKey},
	{ctap.ErrUVBlocked, CodeSecurityKey},
	{ctap.ErrExcluded, CodeKeyEnrolled},
	{ctap.ErrDenied, CodeSecurityKey},
	{ctap.ErrTimeout, CodeSecurityKey},
	{ctap.ErrResponse, CodeSecurityKey},
	{ctap.ErrDevice, CodeSecurityKey},
	{ctap.ErrBrokerUnavailable, CodeBrokerUnavailable},
	{ctap.ErrCommand, CodeSecurityKey},
	{ctap.ErrUVEnforced, CodeSecurityKey},
	{ctap.ErrNoUVSeparation, CodeKeyUnsuitable},
	{ctap.ErrUnsupported, CodeUnavailable},
}
