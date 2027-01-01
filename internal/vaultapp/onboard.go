package vaultapp

import (
	"bytes"
	"context"
	"errors"
	"strings"

	"golang.org/x/text/unicode/norm"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/rpid"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
	"github.com/WayneNani/symbolon/internal/keystore"
)

// Account creation and recovery in the app (05 §1, §4; OI-75), the flows of the CLI's `symbolon init` and
// `symbolon recover` in two steps each. Creating: StartAccount checks the inputs and the server's RP ID (RI-8),
// creates the platform secret, the account and an unsigned recovery-code set and returns the sheet once;
// ConfirmAccount takes one code typed back, signs the set, creates the account at the server and unlocks. Recovering:
// StartRecovery fetches the recovery material and returns the account fingerprint to compare with the sheet;
// FinishRecovery joins this installation with a code as an unconfirmed device (read-only until the head
// confirmation, confirm.go). CancelSetup drops either. Nothing reaches the data directory before the last step.

// AccountRequest is what a new account needs (05 §1).
type AccountRequest struct {
	Server     string `json:"server"`
	Handle     string `json:"handle"`
	DeviceName string `json:"deviceName"`
	// RPID is the account's RP ID for passkeys, fixed for its lifetime (02 RI-1); "" is rpid.Default.
	RPID string `json:"rpId"`
	// Invite is the single-use invite token of the server operator (05 SV-4).
	Invite string `json:"invite"`
	// TPMPIN is the new PIN if the TPM is to seal the device key (07 KS-25), null for the system's key store.
	TPMPIN *string `json:"tpmPin"`
}

// RecoveryRequest names the account a recovery joins (05 §4).
type RecoveryRequest struct {
	Server     string `json:"server"`
	Handle     string `json:"handle"`
	DeviceName string `json:"deviceName"`
	// RPID is the RP ID on the recovery sheet; "" is rpid.Default.
	RPID string `json:"rpId"`
}

// RecoveryCheck is what the user compares with the recovery sheet before typing a code.
type RecoveryCheck struct {
	Fingerprint string `json:"fingerprint"`
}

// onboarding is an account creation or a recovery of this installation that waits for the user's next step.
type onboarding struct {
	server, handle, name, rp string
	// creating: the platform secret, the new device and its genesis output, the unsigned set and the invite.
	stored   storedSecret
	ps       crypto.Secret
	d        *account.Device
	out      *account.Output
	set      *account.RecoverySet
	invite   string
	attempts int
	mode     joinMode
	// with security keys (05 §1.1, and pairing and recovery onto a new security-key device): the chosen authority
	// id and the anchored keys with their checks; stored is then empty (the secret exists only in memory and the
	// wraps). codes are the signed recovery codes of a new account (FinishKeySetup).
	byKey     bool
	authority logs.ID
	keyJoin
	codes *account.Output
	// recovering and pairing: the account; recovering: its served log and the AK envelopes (recovery material, 05
	// §4 step 2).
	acct    logs.ID
	entries []*logs.Entry
	envs    account.Envelopes
}

// joinMode is what an onboarding does with this installation.
type joinMode int

const (
	modeCreate  joinMode = iota // a new account (05 §1, §1.1)
	modeRecover                 // a recovery with a code (05 §4)
	modePair                    // a pairing with security keys before its rendezvous starts (05 §3, §1.1)
	modeSignIn                  // a sign-in with a security key that is a passkey of the account (05 SK-7)
)

// dropOnboarding drops the onboarding's secrets and the platform secret it created in the key store.
func (a *App) dropOnboarding(ctx context.Context) {
	o := a.onboard
	if o == nil {
		return
	}
	a.onboard = nil
	if o.set != nil {
		o.set.Wipe()
	}
	if o.ps != nil {
		o.ps.Wipe()
		o.stored.drop(ctx)
	}
}

// joinTarget checks the server, handle, device name and RP ID of a new account or a recovery: this installation
// holds no device, no pairing runs, and the server reports the same RP ID (RI-8). An earlier onboarding is dropped.
func (a *App) joinTarget(ctx context.Context, server, handle, name, rp string) (*onboarding, error) {
	a.dropOnboarding(ctx)
	if a.pairing != nil {
		return nil, CodeInvalid
	}
	if _, err := a.loadRecord(); !errors.Is(err, errNoDevice) {
		return nil, CodeInvalid // a device exists (or the record is unreadable): never overwrite it
	}
	o := &onboarding{handle: norm.NFC.String(strings.TrimSpace(handle)),
		name: norm.NFC.String(strings.TrimSpace(name)), rp: strings.TrimSpace(rp)}
	s, err := checkServer(strings.TrimSpace(server))
	if err != nil {
		return nil, err
	}
	o.server = s
	if err := checkName(o.name); err != nil {
		return nil, err
	}
	if o.handle == "" {
		return nil, CodeInvalid
	}
	if o.rp == "" {
		o.rp = rpid.Default
	}
	if err := rpid.Check(o.rp); err != nil {
		return nil, err
	}
	served, err := a.cfg.Net.RelyingParty(ctx, o.server)
	if err != nil {
		return nil, err
	}
	return o, rpid.MatchServer(o.rp, served)
}

// StartAccount prepares a new account (05 §1 steps 1–4): the platform secret in the key store (KS-1), the device
// authority, the genesis and an unsigned recovery-code set, whose sheet it returns once.
func (a *App) StartAccount(ctx context.Context, req AccountRequest) (RecoverySheet, error) {
	return setUp(a, ctx, func(ctx context.Context) (RecoverySheet, error) { return a.startAccountLocked(ctx, req) })
}

func (a *App) startAccountLocked(ctx context.Context, req AccountRequest) (RecoverySheet, error) {
	o, err := a.joinTarget(ctx, req.Server, req.Handle, req.DeviceName, req.RPID)
	if err != nil {
		return RecoverySheet{}, err
	}
	o.invite = strings.TrimSpace(req.Invite)
	if o.invite == "" {
		return RecoverySheet{}, CodeInvalid
	}
	if err := a.allowSecret(); err != nil {
		return RecoverySheet{}, err
	}
	o.stored, o.ps, err = a.newSecret(ctx, req.TPMPIN)
	if err != nil {
		return RecoverySheet{}, err
	}
	d, out, err := account.Create(a.options(o.ps, o.name, o.stored.storage))
	invariant(err) // a 32-byte secret and a checked name
	o.d, o.out, o.set = d, out, account.NewRecoverySet()
	a.onboard = o
	return RecoverySheet{Codes: o.set.Codes(), Server: o.server, Handle: o.handle,
		Fingerprint: crypto.Fingerprint(d.Log().GenesisKid()), RPID: o.rp}, nil
}

// ConfirmAccount checks a code typed back (CD-3) and creates the account: the set is signed, the server creates the
// account from the genesis with the invite, the device record is stored, the genesis output and the codes are
// uploaded, and the app is unlocked. A wrong code is counted; the third drops the account. A failure after the
// check drops it too (the user starts again).
func (a *App) ConfirmAccount(ctx context.Context, code string) (RecoveryCodesResult, error) {
	return setUp(a, ctx, func(ctx context.Context) (RecoveryCodesResult, error) {
		return a.confirmAccountLocked(ctx, code)
	})
}

func (a *App) confirmAccountLocked(ctx context.Context, code string) (RecoveryCodesResult, error) {
	o := a.onboard
	if o == nil {
		return RecoveryCodesResult{}, CodeNotFound
	}
	if o.d == nil {
		return RecoveryCodesResult{}, CodeNotFound // a recovery, not a new account
	}
	if !o.set.Contains(code) {
		o.attempts++
		left := maxCodeAttempts - o.attempts
		if left == 0 {
			a.dropOnboarding(ctx)
		}
		return RecoveryCodesResult{AttemptsLeft: left}, nil
	}
	if o.byKey {
		return a.createKeyAccount(ctx, o)
	}
	if err := a.createAccount(ctx, o); err != nil {
		a.dropOnboarding(ctx)
		return RecoveryCodesResult{}, err
	}
	return RecoveryCodesResult{Stored: true}, nil
}

// createKeyAccount stores the setup with keys and opens the device, which creates the account at the server (05 §1.1
// steps 5 and 6). Once stored, a failure at the server keeps the setup: the next unlock with a key resumes it.
func (a *App) createKeyAccount(ctx context.Context, o *onboarding) (RecoveryCodesResult, error) {
	rec, err := a.storeSetup(o)
	if err != nil {
		a.dropOnboarding(ctx)
		return RecoveryCodesResult{}, err
	}
	ps := bytes.Clone(o.ps)
	a.dropOnboarding(ctx)
	if err := a.finishUnlock(ctx, rec, ps); errors.Is(err, CodeSetupRefused) {
		return RecoveryCodesResult{}, err
	} else if err != nil {
		return RecoveryCodesResult{}, CodeUnavailable // stored: the next unlock with a key resumes it
	}
	return RecoveryCodesResult{Stored: true}, nil
}

// createAccount creates the confirmed account at the server and opens its session, as the CLI's init: the genesis
// output first, then the codes (they stay pending until their own upload, 05 §18).
func (a *App) createAccount(ctx context.Context, o *onboarding) error {
	codes, _, err := o.d.ReplaceRecoveryCodesWith(o.set, nil)
	invariant(err) // a new account's only device is confirmed and has no code yet
	conn, err := a.cfg.Net.CreateAccount(ctx, o.server, o.invite, o.handle, o.out.Account[0], o.d.Keys())
	if err != nil {
		return err
	}
	s, err := a.newDevice(o, o.d, conn)
	if err != nil {
		return err
	}
	if err := s.eng.Publish(ctx, o.out); err != nil {
		return err
	}
	if err := s.eng.Publish(ctx, codes); err != nil {
		return err
	}
	if _, err := s.eng.LoadKeyring(ctx, o.d); err != nil {
		return err
	}
	if err := s.save(); err != nil {
		return err
	}
	a.adopt(ctx, o, s)
	return nil
}

// newDevice opens the engine of a device that was just created or joined, with the RP ID the user gave (07 RI-7),
// in a fresh data directory. The caller stores the device record (session.save) once the device is at the server:
// until then the installation stays without a device.
func (a *App) newDevice(o *onboarding, d *account.Device, conn Conn) (*session, error) {
	k, err := account.DeviceKEK(o.ps, d.Authority())
	invariant(err) // a 32-byte platform secret (keystore.SecretSize)
	sk, wrap, err := sync.NewStateKey(k, d.Authority())
	invariant(err) // KEK_dev is 32 bytes
	rec := &record{V: recordVersion, Server: o.server, Handle: o.handle, Account: d.Log().Account(), Name: o.name,
		Authority: d.Authority(), StateKey: wrap}
	if o.byKey {
		o.apply(rec)
	} else {
		rec.KeyStore, rec.StoreID = o.stored.store.Kind(), o.stored.id
	}
	if err := a.resetDirs(); err != nil {
		return nil, err
	}
	if o.byKey {
		if err := a.files().Save(fileKeyChecks, o.sealChecks(sk, d.Authority())); err != nil {
			return nil, err
		}
	}
	s, err := a.newSession(rec, k, sk, d, conn, o.rp, sync.StoredNew)
	if err != nil {
		return nil, err
	}
	return s, s.eng.Persist() // before the device record (07 CS-23)
}

// adopt makes s the unlocked session of the app after an onboarding: the platform secret moves to the session.
func (a *App) adopt(ctx context.Context, o *onboarding, s *session) {
	s.ps, o.ps = o.ps, nil
	a.dropOnboarding(ctx)
	a.setSession(s)
	a.startIdle()
	ctx, end := a.gate.opened(ctx)
	defer end()
	a.syncLocked(ctx)
}

// StartRecovery fetches the recovery material of the account (05 §4 steps 1–2) and returns the account fingerprint,
// which the user compares with the recovery sheet before typing a code.
func (a *App) StartRecovery(ctx context.Context, req RecoveryRequest) (RecoveryCheck, error) {
	return setUp(a, ctx, func(ctx context.Context) (RecoveryCheck, error) { return a.startRecoveryLocked(ctx, req) })
}

func (a *App) startRecoveryLocked(ctx context.Context, req RecoveryRequest) (RecoveryCheck, error) {
	if a.cfg.Store == nil && a.cfg.SecurityKeys == nil && a.cfg.TPM == nil {
		return RecoveryCheck{}, keystore.ErrUnavailable
	}
	o, err := a.joinTarget(ctx, req.Server, req.Handle, req.DeviceName, req.RPID)
	if err != nil {
		return RecoveryCheck{}, err
	}
	l, err := a.fetchRecovery(ctx, o)
	if err != nil {
		return RecoveryCheck{}, err
	}
	a.onboard = o
	return RecoveryCheck{Fingerprint: crypto.Fingerprint(l.GenesisKid())}, nil
}

// fetchRecovery makes o a recovery of the account that the server names for its handle (05 §4 step 2).
func (a *App) fetchRecovery(ctx context.Context, o *onboarding) (*logs.AccountLog, error) {
	anon, err := a.cfg.Net.Anonymous(ctx, o.server)
	if err != nil {
		return nil, err
	}
	mat, err := anon.FetchRecovery(ctx, o.handle)
	if err != nil {
		return nil, err
	}
	entries, err := logs.DecodeEntries(mat.Entries)
	if err != nil {
		return nil, err
	}
	l, err := logs.ReplayAccount(mat.Account, entries)
	if err != nil {
		return nil, err
	}
	o.mode, o.acct, o.entries, o.envs = modeRecover, mat.Account, entries, devicelayer.RecoveryEnvelopes(l, mat.Envelopes)
	return l, nil
}

// FinishRecovery joins this installation with a recovery code (05 §4 steps 3–7): the recovery authority adds the
// new device, signs a session in for it and certifies it; the device is stored unconfirmed and opened like an unlock
// (signed in by its own authority). A code that does not fit (account.ErrCode) keeps the recovery for another code. tpmPIN is
// that of AccountRequest.
func (a *App) FinishRecovery(ctx context.Context, code string, tpmPIN *string) error {
	_, err := setUp(a, ctx, func(ctx context.Context) (struct{}, error) {
		return struct{}{}, a.finishRecoveryLocked(ctx, code, tpmPIN)
	})
	return err
}

func (a *App) finishRecoveryLocked(ctx context.Context, code string, tpmPIN *string) error {
	o := a.onboard
	if o == nil || o.mode != modeRecover {
		return CodeNotFound // nothing, a new account or a pairing
	}
	if o.byKey {
		return a.recoverWithKeys(ctx, o, code)
	}
	return a.recoverWith(ctx, o, tpmPIN, func(opts account.Options) (*account.Device, *account.Output, error) {
		return account.Recover(o.acct, account.RecoveryParams{Served: o.entries, Envelopes: o.envs, Code: code}, opts)
	})
}

// joinFunc makes the device of this installation with the options.
type joinFunc func(account.Options) (*account.Device, *account.Output, error)

// recoverWith is joinStored for a device that a recovery authority adds.
func (a *App) recoverWith(ctx context.Context, o *onboarding, tpmPIN *string, join joinFunc) error {
	return a.joinStored(ctx, o, tpmPIN, join, func(d *account.Device, out *account.Output) error { return a.joinRecovered(ctx, o, d, out) })
}

// joinStored joins this installation by join with a new platform secret in the key store, and publishes the device.
func (a *App) joinStored(ctx context.Context, o *onboarding, tpmPIN *string, join joinFunc,
	publish func(*account.Device, *account.Output) error) error {
	stored, ps, err := a.newSecret(ctx, tpmPIN)
	if err != nil {
		return err
	}
	o.stored, o.ps = stored, ps
	d, out, err := join(a.options(ps, o.name, stored.storage))
	if err != nil {
		o.ps = nil
		ps.Wipe()
		stored.drop(ctx)
		if !errors.Is(err, account.ErrCode) {
			a.dropOnboarding(ctx)
		}
		return err
	}
	if err := publish(d, out); err != nil {
		a.dropOnboarding(ctx)
		return err
	}
	return nil
}

// joinRecovered publishes the recovered device with a session of the recovery authority (05 §4 step 7), stores it
// and opens it as an unlock does: the recovery authority is removed after the confirmation, its session with it.
func (a *App) joinRecovered(ctx context.Context, o *onboarding, d *account.Device, out *account.Output) error {
	rid, _ := d.RecoveryAuthority()
	conn, err := a.cfg.Net.SignIn(ctx, o.server, o.acct, rid, d.RecoverySigner())
	if err != nil {
		return err
	}
	return a.joinWith(ctx, o, d, out, conn)
}

// joinWith publishes a joined device's output over conn (a session of the authority that added it), stores the
// device and opens it as an unlock does.
func (a *App) joinWith(ctx context.Context, o *onboarding, d *account.Device, out *account.Output, conn Conn) error {
	s, err := a.newDevice(o, d, conn)
	if err != nil {
		return err
	}
	if err := s.eng.Publish(ctx, out); err != nil {
		return err
	}
	if err := s.save(); err != nil {
		return err
	}
	ps := o.ps
	o.ps = nil
	a.dropOnboarding(ctx)
	return a.finishUnlock(ctx, s.rec, ps)
}

// CancelSetup drops an account creation or a recovery that waits for the user, and a stored setup with keys whose
// invite and sign-in the server refused (05 §1.1 step 6).
func (a *App) CancelSetup(ctx context.Context) error {
	_, err := setUp(a, ctx, func(ctx context.Context) (struct{}, error) {
		if a.s == nil && a.keyCancel != nil {
			a.keyCancel() // a key ceremony of the setup (EnrollSetupKey then finds no setup)
		}
		a.dropOnboarding(ctx)
		return struct{}{}, a.discardSetup()
	})
	return err
}

// StartAccount checks the inputs and the server's RP ID and returns the recovery sheet of the new account once; the
// codes count against the limit of secrets (secretWindows).
func (b *Bindings) StartAccount(req AccountRequest) (RecoverySheet, error) {
	return run(b, func(ctx context.Context) (RecoverySheet, error) { return b.app.StartAccount(ctx, req) })
}

// ConfirmAccount takes one code of the sheet typed back and creates the account; the app is unlocked afterwards.
func (b *Bindings) ConfirmAccount(code string) (RecoveryCodesResult, error) {
	return run(b, func(ctx context.Context) (RecoveryCodesResult, error) { return b.app.ConfirmAccount(ctx, code) })
}

// StartRecovery fetches the account's recovery material and returns its fingerprint.
func (b *Bindings) StartRecovery(req RecoveryRequest) (RecoveryCheck, error) {
	return run(b, func(ctx context.Context) (RecoveryCheck, error) { return b.app.StartRecovery(ctx, req) })
}

// FinishRecovery joins this installation with a recovery code; the app is unlocked, the device unconfirmed.
func (b *Bindings) FinishRecovery(code string, tpmPIN *string) error {
	return do(b, func(ctx context.Context) error { return b.app.FinishRecovery(ctx, code, tpmPIN) })
}

// CancelSetup drops an account creation or a recovery.
func (b *Bindings) CancelSetup() error { return do(b, b.app.CancelSetup) }
