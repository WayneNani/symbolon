package vaultapp

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"slices"

	"golang.org/x/text/unicode/norm"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/ctap"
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

// passkeyConn registers passkeys through a server session (*client.Session implements it, SK-4).
type passkeyConn interface {
	BeginWebAuthnRegistration(ctx context.Context, authority logs.ID) ([]byte, []byte, error)
	FinishWebAuthnRegistration(ctx context.Context, challengeID, attestation []byte) ([]byte, error)
}

// registrable reports whether entry e can become a passkey authority: an anchor (no authority) of the account's RP ID
// that has no authority entry yet, on a confirmed, writable device online whose connection registers passkeys.
func (s *session) registrable(e securityKeyRecord) error {
	if err := s.anchorFree(e); err != nil {
		return err
	}
	if _, ok := s.conn.(passkeyConn); !ok {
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
// only if the same session is still unlocked. name is the passkey's name in the account log.
func (a *App) RegisterKeyAuthority(ctx context.Context, pin, name string) error {
	name = norm.NFC.String(name)
	if name == "" || len(name) > account.MaxName {
		return CodeInvalid
	}
	a.mu.Lock()
	s, err := a.session()
	var (
		anchors [][]byte
		known   map[string]logs.ID
	)
	if err == nil {
		for _, e := range s.rec.SecurityKeys {
			if s.anchorFree(e) == nil {
				anchors = append(anchors, e.Credential)
			}
		}
		known = knownPasskeys(s.d.Log().Authorities(), s.rec.SecurityKeys)
		_, registers := s.conn.(passkeyConn)
		if len(anchors) == 0 || !registers && len(known) == 0 {
			err = CodeInvalid
		}
		if werr := s.writable(); werr != nil {
			err = errors.Join(CodeInvalid, werr)
		}
	}
	if err == nil && len(s.rec.SecurityKeys) >= maxKeyEntries {
		err = CodeInvalid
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
	invariant(err)                // the engine's RP ID is checked when the state is decoded or created
	pc, _ := s.conn.(passkeyConn) // nil: only a key that already is an authority can be taken (KS-13b)
	acct, device, ps := s.d.Log().Account(), s.rec.Authority, bytes.Clone(s.ps)
	a.mu.Unlock()
	r, err := a.registerConnected(cctx, pc, rp, acct, device, ps, anchors, known, pin)
	clear(ps)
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
	if !slices.ContainsFunc(s.rec.SecurityKeys, func(e securityKeyRecord) bool {
		return logs.HashOf(e.Credential) == r.anchor
	}) {
		return nil, CodeChanged
	}
	out, err := s.d.AddPasskey(r.prf, r.authority, r.entry.Credential, r.synced, name)
	if err != nil {
		return nil, err // nothing was appended
	}
	if err := s.eng.Publish(ctx, out); err != nil {
		invariant(s.d.Discard()) // the account's genesis is acknowledged (the device signed in)
		return out, err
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
	k := unlockKey(r.unlock, s.rec.Authority)
	wrap, err := crypto.Wrap(k, "platform-secret", unlockAD(s.rec.Authority, r.credential), s.ps)
	k.Wipe()
	invariant(err) // a 32-byte key and secret
	return s.addAuthorityEntry(&securityKeyRecord{Credential: r.credential, Wrap: wrap, RPID: storedRPID(s.eng.RPID()),
		Authority: &r.authority}, r.anchor)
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
	credential []byte        // KS-13b: the authority's credential
	entry      *securityKeyRecord
	anchor     logs.Hash
}

// registerConnected runs SK-4 with KS-13a on the one connected key, which must hold one of anchors, or KS-13b when
// the key also holds one of known. With an error, the result is not nil when the server stored the credential (it
// has to be revoked again) or when the key was to be taken (taken: nothing to revoke).
func (a *App) registerConnected(ctx context.Context, pc passkeyConn, rp ctap.RP, acct, device logs.ID,
	ps crypto.Secret, anchors [][]byte, known map[string]logs.ID, pin string) (*registered, error) {
	auths, err := a.securityKeys(ctx)
	if err != nil {
		return nil, err
	}
	defer ctap.CloseAll(auths)
	if len(auths) != 1 {
		return nil, CodeSecurityKey // connect exactly the key to register
	}
	// The anchor on this key: the authority entry takes its check (KS-14f).
	found, err := auths[0].Find(ctx, rp, anchors)
	if errors.Is(err, ctap.ErrNoCredential) {
		return nil, CodeKeyNotEnrolled
	}
	if err != nil {
		return nil, err
	}
	if len(known) > 0 {
		creds := make([][]byte, 0, len(known))
		for c := range known {
			creds = append(creds, []byte(c))
		}
		cred, err := auths[0].Find(ctx, rp, creds)
		if err == nil {
			return takeConnected(ctx, auths[0], rp, acct, device, known[string(cred)], cred, logs.HashOf(found), pin)
		}
		if !errors.Is(err, ctap.ErrNoCredential) {
			return nil, err
		}
	}
	if pc == nil {
		return nil, CodeUnavailable // registering needs a connection that registers passkeys
	}
	authority := logs.NewID()
	cid, opts, err := pc.BeginWebAuthnRegistration(ctx, authority)
	if err != nil {
		return nil, err
	}
	co, err := ctap.ParseCreationOptions(opts, rp)
	if err != nil {
		return nil, err
	}
	p := &keyPrompt{pin: []byte(pin)}
	defer p.wipe()
	cs := ctap.NewSession(auths[0], rp, p)
	defer cs.Close()
	reg, err := cs.Register(ctx, co)
	if err != nil {
		return nil, err
	}
	salt := crypto.PRFSalt(account.PRFInput(acct, authority))
	as, err := cs.AssertTwo(ctx, challenge(), reg.CredentialID, salt[:], unlockSalt(device))
	if err != nil {
		return nil, err
	}
	defer as.PRF2.Wipe()
	stored, err := pc.FinishWebAuthnRegistration(ctx, cid, reg.Response)
	if err != nil {
		as.PRF.Wipe()
		return nil, err
	}
	if !bytes.Equal(stored, reg.CredentialID) {
		return &registered{authority: authority, prf: as.PRF}, CodeSecurityKey // the server stored another one
	}
	k := unlockKey(as.PRF2, device)
	wrap, err := crypto.Wrap(k, "platform-secret", unlockAD(device, reg.CredentialID), ps)
	k.Wipe()
	invariant(err) // a 32-byte key and secret
	return &registered{authority: authority, prf: as.PRF, synced: reg.BackupEligible, anchor: logs.HashOf(found),
		entry: &securityKeyRecord{Credential: reg.CredentialID, Wrap: wrap, RPID: storedRPID(rp.ID()),
			Authority: &authority}}, nil
}

// takeConnected runs KS-13b on a key that holds cred, the credential of passkey authority id: one assertion with both
// salts (05 SK-8). The result always comes back (taken), so that the caller wipes both outputs; it uses output 2 only
// after output 1 derived the authority from the validated log (takeAuthority).
func takeConnected(ctx context.Context, auth *ctap.Authenticator, rp ctap.RP, acct, device logs.ID, id logs.ID,
	cred []byte, anchor logs.Hash, pin string) (*registered, error) {
	p := &keyPrompt{pin: []byte(pin)}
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
func (b *Bindings) RegisterKeyAuthority(pin, name string) error {
	return do(b, func(ctx context.Context) error { return b.app.RegisterKeyAuthority(ctx, pin, name) })
}

// DeclineKeyAuthority is App.DeclineKeyAuthority.
func (b *Bindings) DeclineKeyAuthority(id string) error {
	return do(b, func(context.Context) error { return b.app.DeclineKeyAuthority(id) })
}
