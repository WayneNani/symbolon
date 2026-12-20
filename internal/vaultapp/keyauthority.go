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
	"github.com/WayneNani/symbolon/internal/ctap"
)

// A security key of this device as a passkey authority of the account (05 §1.1 step 7, 05 SK-4, 07 KS-13a, KS-14f).
// RegisterKeyAuthority registers the one connected key, which must hold an anchor of this device (a dedicated
// credential that a silent probe finds on it): a new credential at the server (SK-4), one assertion with both salts,
// output 1 derives the authority (PK-4) and output 2 wraps the platform secret as the key's authority entry. The
// authority entry takes the anchor's check (KS-14c carries over); the anchor is removed after the first unlock with
// the authority entry (dropAnchor). DeclineKeyAuthority keeps a key a lock of this device only.

// passkeyConn registers passkeys through a server session (*client.Session implements it, SK-4).
type passkeyConn interface {
	BeginWebAuthnRegistration(ctx context.Context, authority logs.ID) ([]byte, []byte, error)
	FinishWebAuthnRegistration(ctx context.Context, challengeID, attestation []byte) ([]byte, error)
}

// registrable reports whether entry e can become a passkey authority: an anchor (no authority) of the account's RP ID
// that has no authority entry yet, on a confirmed, writable device online whose connection registers passkeys.
func (s *session) registrable(e securityKeyRecord) error {
	if e.Authority != nil || e.RPID != storedRPID(s.eng.RPID()) {
		return CodeInvalid
	}
	if s.paired(logs.HashOf(e.Credential)) {
		return CodeInvalid
	}
	if _, ok := s.conn.(passkeyConn); !ok {
		return CodeUnavailable
	}
	return s.writable()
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
	var anchors [][]byte
	if err == nil {
		for _, e := range s.rec.keys() {
			if s.registrable(e) == nil {
				anchors = append(anchors, e.Credential)
			}
		}
		if len(anchors) == 0 {
			err = errors.Join(CodeInvalid, s.writable())
		}
	}
	if err == nil && len(s.rec.keys()) >= maxKeyEntries {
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
	pc, _ := s.conn.(passkeyConn) // registrable checked the connection
	acct, device, ps := s.d.Log().Account(), s.rec.Authority, bytes.Clone(s.ps)
	a.mu.Unlock()
	r, err := a.registerConnected(cctx, pc, rp, acct, device, ps, anchors, pin)
	clear(ps)
	end()
	a.mu.Lock()
	defer a.mu.Unlock()
	if r != nil {
		defer r.prf.Wipe()
	}
	if a.s != s {
		// The lock cancelled the ceremony, or came after it: nothing is appended, a stored credential is revoked.
		if r != nil {
			return errors.Join(CodeLocked, s.conn.RevokeAuthority(ctx, r.authority))
		}
		return CodeLocked
	}
	if err != nil {
		if r != nil { // the server stored a credential that is no authority
			return errors.Join(err, s.conn.RevokeAuthority(ctx, r.authority))
		}
		return err
	}
	// A key removed while it waited for the touch stays removed (07 KS-11): nothing is appended, the credential is
	// revoked.
	if !slices.ContainsFunc(s.rec.keys(), func(e securityKeyRecord) bool {
		return logs.HashOf(e.Credential) == r.anchor
	}) {
		return errors.Join(CodeChanged, s.conn.RevokeAuthority(ctx, r.authority))
	}
	out, err := s.d.AddPasskey(r.prf, r.authority, r.entry.Credential, r.synced, name)
	if err != nil {
		// Nothing was appended: remove the credential at the server again (SK-4 step 5).
		return errors.Join(err, s.conn.RevokeAuthority(ctx, r.authority))
	}
	if err := s.eng.Publish(ctx, out); err != nil {
		invariant(s.d.Discard()) // the account's genesis is acknowledged (the device signed in)
		return errors.Join(err, s.conn.RevokeAuthority(ctx, r.authority))
	}
	// The passkey is in the account from here on and keeps its credential: a failure below leaves the key an anchor
	// of this device (the key itself refuses a second registration: the server excludes the credential it holds).
	return s.addAuthorityEntry(r.entry, r.anchor)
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
	rec.setKeys(append(slices.Clone(s.rec.keys()), *e), checks)
	if err := s.app.saveRecord(&rec); err != nil {
		return err
	}
	s.rec, s.checks, s.anchors = &rec, checks, m.anchors
	return nil
}

// registered is the result of the ceremony of RegisterKeyAuthority.
type registered struct {
	authority logs.ID
	prf       crypto.Secret // output 1: derives the authority
	synced    bool
	entry     *securityKeyRecord
	anchor    logs.Hash
}

// registerConnected runs SK-4 with KS-13a on the one connected key, which must hold one of anchors. With an error,
// the result is not nil when the server stored the credential (it has to be revoked again).
func (a *App) registerConnected(ctx context.Context, pc passkeyConn, rp ctap.RP, acct, device logs.ID,
	ps crypto.Secret, anchors [][]byte, pin string) (*registered, error) {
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

// DeclineKeyAuthority keeps the key id a lock of this device only (05 §1.1 step 1): the app no longer offers step 7
// for it; RegisterKeyAuthority still registers it when asked.
func (a *App) DeclineKeyAuthority(id string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	s, err := a.session()
	if err != nil {
		return err
	}
	i := slices.IndexFunc(s.rec.keys(), func(e securityKeyRecord) bool { return e.id() == id })
	if i < 0 {
		return CodeNotFound
	}
	h := logs.HashOf(s.rec.keys()[i].Credential)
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
