package vaultapp

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/ctap"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// Sign-in with a security key on a new device (05 §2.1 SK-7, OI-282), the desktop app's counterpart of `symbolon
// unlock --key`. Like a pairing or a recovery with keys (joinkeys.go) the device first anchors its keys (05 §1.1 steps
// 2–4: BeginKeySignIn, EnrollSetupKey, RemoveSetupKey); FinishKeySignIn then signs in with a connected key that is a
// PRF passkey of the account (SK-7 steps 1–5, the server's credential list is only a claim) and joins as an
// unconfirmed device signed by that passkey authority (step 6: LC-2, PK-4, AB-2, AK-3, AL-12), with the anchors'
// authority id and storage. Head confirmation follows (05 §3.1, CF-5); then RegisterKeyAuthority takes the key as the
// device's authority entry (KS-13b).

// webauthnLogin is an open WebAuthn sign-in (SK-7, SV-3).
type webauthnLogin interface {
	Options() []byte
	Credentials() []client.WebAuthnCredential
	Finish(ctx context.Context, assertion []byte) (Conn, []byte, error)
}

// webauthnConnector starts WebAuthn sign-ins; the production connector implements it, core/client checks that the
// challenge binds the session key (SV-3).
type webauthnConnector interface {
	BeginWebAuthnLogin(ctx context.Context, server string, account logs.ID) (webauthnLogin, error)
}

// BeginWebAuthnLogin starts a WebAuthn sign-in of account.
func (c clientConnector) BeginWebAuthnLogin(ctx context.Context, server string, acct logs.ID) (webauthnLogin,
	error) {
	cl, err := c.client(server)
	if err != nil {
		return nil, err
	}
	l, err := cl.BeginWebAuthnLogin(ctx, acct)
	if err != nil {
		return nil, err
	}
	return clientLogin{l}, nil
}

type clientLogin struct{ l *client.WebAuthnLogin }

func (c clientLogin) Options() []byte                          { return c.l.Options }
func (c clientLogin) Credentials() []client.WebAuthnCredential { return c.l.Credentials }

func (c clientLogin) Finish(ctx context.Context, assertion []byte) (Conn, []byte, error) {
	s, id, err := c.l.Finish(ctx, assertion)
	if err != nil {
		return nil, nil, err
	}
	return s, id, nil
}

// BeginKeySignIn starts a sign-in with a security key (SK-7) on this installation: the inputs and the server's RP ID
// as for a recovery (RI-8), the account of the handle, then the platform secret and the authority id in memory for the
// anchors. deviceOnly keeps the anchors locks of this device only.
func (a *App) BeginKeySignIn(ctx context.Context, req RecoveryRequest, deviceOnly bool) (KeySetup, error) {
	return setUp(a, ctx, func(ctx context.Context) (KeySetup, error) {
		if err := a.beginKeySignInLocked(ctx, req); err != nil {
			return KeySetup{}, err
		}
		a.onboard.useKeys(deviceOnly)
		return a.keySetup(a.onboard), nil
	})
}

func (a *App) beginKeySignInLocked(ctx context.Context, req RecoveryRequest) error {
	if a.cfg.SecurityKeys == nil {
		return CodeUnavailable
	}
	wc, ok := a.cfg.Net.(webauthnConnector)
	if !ok {
		return CodeUnavailable
	}
	o, err := a.joinTarget(ctx, req.Server, req.Handle, req.DeviceName, req.RPID)
	if err != nil {
		return err
	}
	o.mode = modeSignIn
	if o.acct, err = a.cfg.Net.Resolve(ctx, o.server, o.handle); err != nil {
		return err
	}
	// Before the user touches any key for the anchors: is there a passkey to sign in with? This sign-in is not used further.
	if _, err := beginPasskeyLogin(ctx, wc, o.server, o.acct, o.rp); err != nil {
		return err
	}
	a.onboard = o
	return nil
}

// passkeyLogin is an open sign-in with what the server says about the account's passkeys (only a claim, LC-2).
type passkeyLogin struct {
	webauthnLogin
	rp          ctap.RP
	challenge   []byte
	salts       map[string][]byte
	authorities map[string]logs.ID
}

// beginPasskeyLogin runs SK-7 steps 1 to 3: the options must bind the session key (core/client) and name the account's RP ID;
// the candidates are the allowed credentials the server lists with an authority id. CodeNoAccountKey without any.
func beginPasskeyLogin(ctx context.Context, wc webauthnConnector, server string, acct logs.ID, rpID string) (*passkeyLogin, error) {
	rp, err := ctap.NewRP(rpID)
	invariant(err) // joinTarget checked the RP ID
	login, err := wc.BeginWebAuthnLogin(ctx, server, acct)
	if errors.Is(err, sync.ErrNotFound) {
		return nil, CodeNoAccountKey // the server knows the account (Resolve), but no passkey of it
	}
	if err != nil {
		return nil, err
	}
	ro, err := ctap.ParseRequestOptions(login.Options(), rp)
	if err != nil {
		return nil, err
	}
	salts, authorities := passkeySalts(acct, ro.Allow, login.Credentials())
	if len(salts) == 0 {
		return nil, CodeNoAccountKey // only login-only credentials
	}
	return &passkeyLogin{login, rp, ro.Challenge, salts, authorities}, nil
}

// signedIn is what SK-7 steps 1–6 bring before the device joins.
type signedIn struct {
	conn      Conn
	served    []*logs.Entry
	envs      account.Envelopes
	authority logs.ID
	prf       crypto.Secret
}

// FinishKeySignIn signs in with the one connected key that is a passkey of the account (one touch, the PIN once) and
// joins as an unconfirmed device; the app is unlocked afterwards. A key that is no passkey of the account, a dismissed
// touch or an unreachable server keep the anchored keys for another try; a server that lies about the credential
// (LC-2, PK-4, AB-2) or a join that fails drops them. A phone has no anchors (Mobile.StartKeySignIn): it joins with a new
// platform secret in its key store.
func (a *App) FinishKeySignIn(ctx context.Context, pin string) error {
	a.mu.Lock()
	var err error
	o := a.onboard
	if o == nil || o.mode != modeSignIn {
		err = CodeNotFound
	} else if o.byKey && len(o.keys) == 0 {
		err = CodeInvalid
	}
	var end func()
	cctx := ctx
	if err == nil {
		cctx, end, err = a.beginKeyCeremony(ctx)
	}
	if err != nil {
		a.mu.Unlock()
		return err
	}
	wc, _ := a.cfg.Net.(webauthnConnector) // BeginKeySignIn checked it
	server, acct, rp := o.server, o.acct, o.rp
	a.mu.Unlock()
	in, err := a.signInWithKey(cctx, wc, server, acct, rp, pin)
	end()
	if in != nil {
		defer in.prf.Wipe()
	}
	_, err = setUp(a, ctx, func(ctx context.Context) (struct{}, error) {
		return struct{}{}, a.finishKeySignInLocked(ctx, o, in, err)
	})
	return err
}

// finishKeySignInLocked joins with the result of the sign-in; a.mu is held.
func (a *App) finishKeySignInLocked(ctx context.Context, o *onboarding, in *signedIn, err error) error {
	if a.onboard != o {
		return CodeNotFound // cancelled meanwhile: nothing is kept
	}
	if errors.Is(err, logs.ErrBinding) {
		a.dropOnboarding(ctx)
		return err
	}
	if err != nil {
		return err
	}
	join := func(opts account.Options) (*account.Device, *account.Output, error) {
		return account.UnlockWithPasskey(o.acct, account.PasskeyUnlock{Served: in.served, Envelopes: in.envs,
			Authority: in.authority, PRF: in.prf}, opts)
	}
	if !o.byKey {
		return a.joinStored(ctx, o, nil, join, func(d *account.Device, out *account.Output) error {
			return a.joinWith(ctx, o, d, out, in.conn)
		})
	}
	d, out, err := join(a.joinOptions(o))
	if err == nil {
		err = a.joinWith(ctx, o, d, out, in.conn)
	}
	if err != nil {
		a.dropOnboarding(ctx)
	}
	return err
}

// signInWithKey runs SK-7 steps 1–6 up to the join (beginPasskeyLogin): the key that holds one of the candidates signs in
// with the PRF salt of that authority; the session must be the credential's, and the validated log must list it for that
// authority (LC-2).
func (a *App) signInWithKey(ctx context.Context, wc webauthnConnector, server string, acct logs.ID, rpID,
	pin string) (*signedIn, error) {
	login, err := beginPasskeyLogin(ctx, wc, server, acct, rpID)
	if err != nil {
		return nil, err
	}
	auths, err := a.securityKeys(ctx)
	if err != nil {
		return nil, err
	}
	defer ctap.CloseAll(auths)
	p := a.keyPrompt(pin)
	defer p.wipe()
	as, err := ctap.SignIn(ctx, auths, login.rp, login.challenge, login.salts, p)
	if errors.Is(err, ctap.ErrNoCredential) {
		return nil, CodeKeyNotEnrolled
	}
	if err != nil {
		return nil, err
	}
	in := &signedIn{prf: as.PRF, authority: login.authorities[string(as.CredentialID)]}
	conn, used, err := login.Finish(ctx, as.Response)
	if err != nil {
		return in, err
	}
	if !bytes.Equal(used, as.CredentialID) {
		return in, fmt.Errorf("%w: the server signed in another credential", logs.ErrBinding)
	}
	raw, err := conn.GetLog(ctx, logs.LogID{Kind: logs.KindAccount, ID: acct}, 0)
	if err != nil {
		return in, err
	}
	served, err := logs.DecodeEntries(raw)
	if err != nil {
		return in, err
	}
	l, err := logs.ReplayAccount(acct, served)
	if err != nil {
		return in, err
	}
	au, err := listedPasskey(l, in.authority, used)
	if err != nil {
		return in, err
	}
	kid := au.Kid()
	envs, err := conn.GetEnvelopes(ctx, kid[:], 0)
	if err != nil {
		return in, err
	}
	in.conn, in.served, in.envs = conn, served, devicelayer.RecoveryEnvelopes(l, envs)
	return in, nil
}

// passkeySalts returns the hmac-secret salt (PK-2) of every allowed credential the server lists with an authority
// id, and that authority id. Login-only credentials and credentials outside the allow list are left out.
func passkeySalts(acct logs.ID, allow [][]byte, creds []client.WebAuthnCredential) (map[string][]byte,
	map[string]logs.ID) {
	allowed := map[string]bool{}
	for _, id := range allow {
		allowed[string(id)] = true
	}
	salts, authorities := map[string][]byte{}, map[string]logs.ID{}
	for _, c := range creds {
		if c.Authority == nil || !allowed[string(c.ID)] {
			continue
		}
		s := crypto.PRFSalt(account.PRFInput(acct, *c.Authority))
		salts[string(c.ID)], authorities[string(c.ID)] = s[:], *c.Authority
	}
	return salts, authorities
}

// listedPasskey requires an active passkey authority with that id whose credential is the one used (LC-2); the
// server's mapping is only a claim.
func listedPasskey(l *logs.AccountLog, authority logs.ID, credential []byte) (*logs.Authority, error) {
	a, ok := l.Authority(authority)
	if !ok || !listsCredential(a, credential) {
		return nil, fmt.Errorf("%w: the account log does not list this security key for its authority (LC-2)",
			logs.ErrBinding)
	}
	return a, nil
}

// listsCredential reports whether a is an active passkey authority of credential.
func listsCredential(a *logs.Authority, credential []byte) bool {
	return a.Kind == logs.AuthorityPasskey && !a.Removed && bytes.Equal(a.CredentialID, credential)
}

// Bindings of the sign-in with a key.

// BeginKeySignIn is App.BeginKeySignIn.
func (b *Bindings) BeginKeySignIn(req RecoveryRequest, deviceOnly bool) (KeySetup, error) {
	return run(b, func(ctx context.Context) (KeySetup, error) { return b.app.BeginKeySignIn(ctx, req, deviceOnly) })
}

// StartKeySignIn starts a sign-in on a phone, which its own key store opens: no key becomes its lock. FinishKeySignIn joins.
func (m *Mobile) StartKeySignIn(req RecoveryRequest) error {
	return do(m.b, func(ctx context.Context) error {
		_, err := setUp(m.b.app, ctx, func(ctx context.Context) (struct{}, error) {
			return struct{}{}, m.b.app.beginKeySignInLocked(ctx, req)
		})
		return err
	})
}

// FinishKeySignIn is App.FinishKeySignIn.
func (b *Bindings) FinishKeySignIn(pin string) error {
	return do(b, func(ctx context.Context) error { return b.app.FinishKeySignIn(ctx, pin) })
}
