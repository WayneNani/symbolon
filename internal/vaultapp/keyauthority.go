package vaultapp

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"slices"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/ctap"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// A security key of this device as a passkey authority of the account (05 §1.1 step 7, 05 SK-4, 07 KS-13a, KS-14f).
// RegisterKeyAuthority registers the one connected key, which must hold an anchor of this device (a dedicated
// credential that a silent probe finds on it): a new credential at the server (SK-4), one assertion with both salts,
// output 1 derives the authority (PK-4) and output 2 wraps the platform secret as the key's authority entry. The
// authority entry takes the anchor's check (KS-14c carries over); the anchor is removed after the first unlock with
// the authority entry (dropAnchor). A key that already holds the credential of an active passkey authority of the
// account (a paired device, KS-13b) is not registered again: one assertion over that credential with both salts,
// output 1 must derive that authority (PK-4, AB-2) before output 2 wraps the platform secret. DeclineKeyAuthority
// keeps a key a lock of this device only.

// registrable reports whether entry e can become a passkey authority: an anchor (no authority) of the account's RP ID
// that has no authority entry yet, on a confirmed, writable device online whose connection registers passkeys.
func (s *session) registrable(e securityKeyRecord) error {
	if err := s.anchorFree(e); err != nil {
		return err
	}
	if _, ok := s.conn.(devicelayer.PasskeyConn); !ok {
		return CodeUnavailable
	}
	return s.writable()
}

// anchorFree reports whether entry e is an anchor of the account's RP ID without an authority entry yet.
func (s *session) anchorFree(e securityKeyRecord) error {
	if e.Authority != nil || e.RPID != storedRPID(s.eng.RPID()) {
		return CodeInvalid
	}
	if s.paired(logs.HashOf(e.Credential)) {
		return CodeInvalid
	}
	return nil
}

// knownPasskeys are the credentials of the active passkey authorities of auths that no entry of entries uses yet
// (KS-13b), by credential.
func knownPasskeys(auths []*logs.Authority, entries []securityKeyRecord) map[string]logs.ID {
	used := map[logs.ID]bool{}
	for _, e := range entries {
		if e.Authority != nil {
			used[*e.Authority] = true
		}
	}
	out := map[string]logs.ID{}
	for _, au := range auths {
		if au.Kind != logs.AuthorityPasskey || au.Removed || len(au.CredentialID) == 0 || used[au.ID] {
			continue
		}
		out[string(au.CredentialID)] = au.ID
	}
	return out
}

// RegisterKeyAuthority registers the one connected key as a passkey authority of the account (07 KS-13a): two
// touches, the PIN once (KS-14e). The ceremony runs outside the app's mutex; the entry and the record are written
// only if the same session is still unlocked. The passkey is called in the account as the key on this device; name is for a key
// without one.
//
// keys are the ids of the keys that the user was asked about: any other key of this device is CodeKeyNotEnrolled, also one
// that the user keeps for this device. A key whose origin is not confirmed is CodeKeyUnconfirmed, unless the user accepted
// that (anyway, 05 SK-4a): it was enrolled as a lock of this device only.
func (a *App) RegisterKeyAuthority(ctx context.Context, pin, name string, keys []string, anyway bool) error {
	return a.registerKey(ctx, pin, name, keys, true, anyway)
}

// registerKey is RegisterKeyAuthority with lock. Without, the key becomes a passkey of the account that new devices sign in
// with, and no lock of this device: that of a phone is its key store (as `symbolon passkey add`, 05 SK-4).
func (a *App) registerKey(ctx context.Context, pin, name string, keys []string, lock, anyway bool) error {
	name, ok := devicelayer.AuthorityName(name)
	if !ok {
		return CodeInvalid
	}
	a.mu.Lock()
	s, err := a.session()
	var (
		anchors [][]byte
		known   map[string]logs.ID
	)
	if err == nil && lock {
		for _, e := range s.rec.SecurityKeys {
			if s.anchorFree(e) == nil && slices.Contains(keys, e.id()) {
				anchors = append(anchors, e.Credential)
			}
		}
		known = knownPasskeys(s.d.Log().Authorities(), s.rec.SecurityKeys)
		_, registers := s.conn.(devicelayer.PasskeyConn)
		if len(anchors) == 0 || !registers && len(known) == 0 || len(s.rec.SecurityKeys) >= maxKeyEntries {
			err = CodeInvalid
		}
	}
	if s != nil {
		if werr := s.writable(); werr != nil {
			err = errors.Join(CodeInvalid, werr)
		}
	}
	var (
		end  func()
		cctx context.Context // the ceremony's: end and the lock cancel it; the uploads after it run under ctx
	)
	if err == nil {
		cctx, end, err = a.beginKeyCeremony(ctx)
	}
	if err != nil {
		a.mu.Unlock()
		return err
	}
	rp, err := ctap.NewRP(s.eng.RPID())
	invariant(err)                            // the engine's RP ID is checked when the state is decoded or created
	pc, _ := s.conn.(devicelayer.PasskeyConn) // nil: only a key that already is an authority can be taken (KS-13b)
	acct, device, ps := s.d.Log().Account(), s.rec.Authority, bytes.Clone(s.ps)
	a.mu.Unlock()
	r, err := a.registerConnected(cctx, pc, rp, acct, device, ps, anchors, known, pin, anyway)
	clear(ps)
	if r == nil && cctx.Err() != nil {
		err = cctx.Err() // cancelled while the keys were opened: that is not "no key"
	}
	end()
	if r == nil {
		return a.unlessLocked(s, err)
	}
	defer r.prf.Wipe()
	defer r.unlock.Wipe()
	conn := s.conn
	out, err := a.finishRegistration(ctx, s, r, name, err)
	if err == nil || r.taken || errors.Is(err, errKeyRecord) {
		return err
	}
	return errors.Join(err, settlePasskey(ctx, conn, r.authority, out))
}

// unlessLocked is err, or CodeLocked when s is no longer the open session (the lock cancelled what failed).
func (a *App) unlessLocked(s *session, err error) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.s != s {
		return CodeLocked
	}
	return err
}

// errKeyRecord: the passkey is in the account, but its entry could not be stored on this device.
var errKeyRecord = errors.New("the security key's entry was not stored")

// settlePasskey ends a registration that failed after the server stored the credential (SK-4 step 5). out is the
// output whose upload broke off, nil if there was none. A server that holds its log entry after all (the answer was
// lost, or a lock cancelled the request) has the passkey in the account: it keeps the credential and gets the
// envelopes. Otherwise the credential is removed again. It asks the server without the app's mutex and also after a
// lock: everything it sends is public or sealed already.
func settlePasskey(ctx context.Context, conn Conn, authority logs.ID, out *account.Output) error {
	if out == nil {
		return conn.RevokeAuthority(ctx, authority)
	}
	e := out.Account[0] // an added passkey is one entry with its envelopes
	served, err := conn.GetLog(ctx, e.Log, e.Seq)
	if err != nil {
		return err
	}
	if len(served) == 0 || !bytes.Equal(served[0], e.Encode()) {
		return conn.RevokeAuthority(ctx, authority)
	}
	for _, env := range out.Envelopes {
		if _, err := conn.PutEnvelope(ctx, sync.Envelope{ID: logs.NewID(), Recipient: env.Recipient[:], LogSeq: &e.Seq,
			Payload: env.Bytes}); err != nil {
			return err
		}
	}
	return nil
}

// finishRegistration appends the registered passkey r to the account and stores the key's authority entry, if s is
// still the open session; err is the ceremony's. When the upload fails it returns the output for settlePasskey.
func (a *App) finishRegistration(ctx context.Context, s *session, r *registered, name string, err error) (
	*account.Output, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	ctx, end := a.interruptible(ctx)
	defer end()
	if r.taken {
		return nil, a.takeAuthority(s, r, err)
	}
	if a.s != s {
		return nil, CodeLocked // the lock cancelled the ceremony, or came after it: nothing is appended
	}
	if err != nil {
		return nil, err // the server stored a credential that is no authority
	}
	// A key removed while it waited for the touch stays removed (07 KS-11): nothing is appended.
	if r.entry != nil && !slices.ContainsFunc(s.rec.SecurityKeys, func(e securityKeyRecord) bool {
		return logs.HashOf(e.Credential) == r.anchor
	}) {
		return nil, CodeChanged
	}
	if own := s.keyNames[r.anchor]; own != "" {
		name = own // whichever of its keys the user connected
	}
	out, err := s.d.AddPasskey(r.prf, r.authority, r.credential, r.synced, name)
	if err != nil {
		return nil, err // nothing was appended
	}
	if err := s.eng.Publish(ctx, out); err != nil {
		invariant(s.d.Discard()) // the account's genesis is acknowledged (the device signed in)
		return out, err
	}
	if r.entry == nil {
		return nil, nil
	}
	// The passkey is in the account from here on and keeps its credential: a failure below leaves the key an anchor
	// of this device, and the next RegisterKeyAuthority takes the authority the key holds (KS-13b).
	if err := s.addAuthorityEntry(r.entry, r.anchor); err != nil {
		return nil, errors.Join(errKeyRecord, err)
	}
	return nil, nil
}

// addAuthorityEntry stores the authority entry of a key with the check of its anchor: the sealed copy first (a
// superset is harmless), then the record. The saved device does not change with an added passkey (account.Saved).
func (s *session) addAuthorityEntry(e *securityKeyRecord, anchor logs.Hash) error {
	h := logs.HashOf(e.Credential)
	checks := maps.Clone(s.checks)
	checks[h] = s.checks[anchor]
	m := s.marks()
	m.anchors = maps.Clone(s.anchors)
	m.anchors[h] = anchor
	if err := s.app.files().Save(fileKeyChecks, sealKeyChecks(s.sk, s.rec.Authority, checks, m)); err != nil {
		return err
	}
	rec := *s.rec
	rec.setKeys(append(slices.Clone(s.rec.SecurityKeys), *e), checks)
	if err := s.app.saveRecord(&rec); err != nil {
		return err
	}
	s.rec, s.checks, s.anchors = &rec, checks, m.anchors
	return nil
}

// takeAuthority stores the authority entry of a key that already is a passkey authority of the account (KS-13b) once
// output 1 derived that authority from the validated log (PK-4, AB-2); nothing reaches the server, so a failure
// revokes nothing. a.mu is held.
func (a *App) takeAuthority(s *session, r *registered, err error) error {
	if a.s != s {
		return CodeLocked
	}
	if err != nil {
		return err
	}
	if err := account.CheckPasskey(s.d.Log(), r.authority, r.prf); err != nil {
		return err // output 2 is never used
	}
	if !slices.ContainsFunc(s.rec.SecurityKeys, func(e securityKeyRecord) bool {
		return logs.HashOf(e.Credential) == r.anchor
	}) {
		return CodeChanged // removed while it waited for the touch (07 KS-11)
	}
	return s.addAuthorityEntry(wrapEntry(r.unlock, s.rec.Authority, r.credential, s.ps, s.eng.RPID(), r.authority), r.anchor)
}

// registered is the result of the ceremony of RegisterKeyAuthority. taken: the key already held the credential of a
// passkey authority (KS-13b); nothing was registered at the server, and output 2 (unlock) waits for the check of
// output 1 against the log before it wraps anything (takeAuthority).
type registered struct {
	authority  logs.ID
	prf        crypto.Secret // output 1: derives the authority
	synced     bool
	taken      bool
	unlock     crypto.Secret // KS-13b: output 2
	credential []byte        // the authority's credential
	entry      *securityKeyRecord
	anchor     logs.Hash
}

// registerConnected runs SK-4 on the one connected key. With anchors it must hold one of them and gets an entry (KS-13a), or
// KS-13b runs when the key also holds one of known. With an error, the result is not nil when the server stored the credential (it
// has to be revoked again) or when the key was to be taken (taken: nothing to revoke).
func (a *App) registerConnected(ctx context.Context, pc devicelayer.PasskeyConn, rp ctap.RP, acct, device logs.ID,
	ps crypto.Secret, anchors [][]byte, known map[string]logs.ID, pin string, anyway bool) (*registered, error) {
	auths, err := a.securityKeys(ctx)
	if err != nil {
		return nil, err
	}
	defer ctap.CloseAll(auths)
	if len(auths) != 1 {
		return nil, CodeSecurityKey // connect exactly the key to register
	}
	var found, lock []byte
	if len(anchors) > 0 {
		// The anchor on this key: the authority entry takes its check (KS-14f).
		found, err = auths[0].Find(ctx, rp, anchors)
		if errors.Is(err, ctap.ErrNoCredential) {
			return nil, CodeKeyNotEnrolled
		}
		if err != nil {
			return nil, err
		}
		lock = unlockSalt(device)
	}
	if len(known) > 0 {
		creds := make([][]byte, 0, len(known))
		for c := range known {
			creds = append(creds, []byte(c))
		}
		cred, err := auths[0].Find(ctx, rp, creds)
		if err == nil {
			return takeConnected(ctx, auths[0], rp, acct, device, known[string(cred)], cred, logs.HashOf(found), a.keyPrompt(pin))
		}
		if !errors.Is(err, ctap.ErrNoCredential) {
			return nil, err
		}
	}
	if pc == nil {
		return nil, CodeUnavailable // registering needs a connection that registers passkeys
	}
	p := a.keyPrompt(pin)
	defer p.wipe()
	n, err := devicelayer.CreatePasskey(ctx, pc, auths[0], rp, acct, lock, func(att ctap.Attestation) bool {
		return anyway || a.attestCheck(att)
	}, p)
	if n == nil {
		return nil, err
	}
	r := &registered{authority: n.Authority, prf: n.Outputs.PRF, synced: n.Registration.BackupEligible,
		credential: n.Registration.CredentialID}
	if err != nil {
		n.Outputs.PRF2.Wipe()
		return r, err
	}
	if found == nil {
		return r, nil
	}
	r.anchor, r.entry = logs.HashOf(found), wrapEntry(n.Outputs.PRF2, device, r.credential, ps, rp.ID(), r.authority)
	return r, nil
}

// wrapEntry is the authority entry of credential: output 2 (07 KS-13a), which it wipes, wraps the platform secret.
func wrapEntry(out crypto.Secret, device logs.ID, credential []byte, ps crypto.Secret, rpID string, authority logs.ID) *securityKeyRecord {
	k := unlockKey(out, device)
	defer k.Wipe()
	out.Wipe()
	wrap, err := crypto.Wrap(k, "platform-secret", unlockAD(device, credential), ps)
	invariant(err) // a 32-byte key and secret
	return &securityKeyRecord{Credential: credential, Wrap: wrap, RPID: storedRPID(rpID), Authority: &authority}
}

// takeConnected runs KS-13b on a key that holds cred, the credential of passkey authority id: one assertion with both
// salts (05 SK-8). The result always comes back (taken), so that the caller wipes both outputs; it uses output 2 only
// after output 1 derived the authority from the validated log (takeAuthority).
func takeConnected(ctx context.Context, auth *ctap.Authenticator, rp ctap.RP, acct, device logs.ID, id logs.ID,
	cred []byte, anchor logs.Hash, p *keyPrompt) (*registered, error) {
	defer p.wipe()
	cs := ctap.NewSession(auth, rp, p)
	defer cs.Close()
	salt := crypto.PRFSalt(account.PRFInput(acct, id))
	as, err := cs.AssertTwo(ctx, challenge(), cred, salt[:], unlockSalt(device))
	if err != nil {
		return &registered{authority: id, taken: true}, err
	}
	return &registered{authority: id, prf: as.PRF, unlock: as.PRF2, credential: cred, taken: true, anchor: anchor}, nil
}

// DeclineKeyAuthority keeps the key id a lock of this device only (05 §1.1 step 1): the app no longer offers step 7
// for it; RegisterKeyAuthority still registers it when asked.
func (a *App) DeclineKeyAuthority(id string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	s, err := a.session()
	if err != nil {
		return err
	}
	i := slices.IndexFunc(s.rec.SecurityKeys, func(e securityKeyRecord) bool { return e.id() == id })
	if i < 0 {
		return CodeNotFound
	}
	h := logs.HashOf(s.rec.SecurityKeys[i].Credential)
	if s.deviceOnly[h] {
		return nil
	}
	s.deviceOnly[h] = true
	if err := s.saveKeyChecks(s.checks); err != nil {
		delete(s.deviceOnly, h)
		return err
	}
	return nil
}

// Bindings of the key authority.

// RegisterKeyAuthority is App.RegisterKeyAuthority.
func (b *Bindings) RegisterKeyAuthority(pin, name string, keys []string, anyway bool) error {
	return do(b, func(ctx context.Context) error { return b.app.RegisterKeyAuthority(ctx, pin, name, keys, anyway) })
}

// AddSecurityKey registers the one connected key as a passkey of the account: a new device signs in with it. It does not
// open this device. A key whose origin is not confirmed is CodeKeyUnconfirmed (05 SK-4a), unless the user accepted that
// (anyway).
func (m *Mobile) AddSecurityKey(pin, name string, anyway bool) error {
	return do(m.b, func(ctx context.Context) error { return m.b.app.registerKey(ctx, pin, name, nil, false, anyway) })
}

// CancelSecurityKey ends AddSecurityKey while it waits for a touch (CodeCancelled); without one it does nothing.
func (m *Mobile) CancelSecurityKey() {
	a := m.b.app
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.keyCancel != nil {
		a.keyCancel()
	}
}

// DeclineKeyAuthority is App.DeclineKeyAuthority.
func (b *Bindings) DeclineKeyAuthority(id string) error {
	return do(b, func(context.Context) error { return b.app.DeclineKeyAuthority(id) })
}
