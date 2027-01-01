package vaultapp

import (
	"context"
	"crypto/rand"
	"errors"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/internal/keystore"
)

// Pairing and recovery onto a new security-key device (05 §1.1 last paragraph, 07 KS-14, OI-282). Both run steps 2
// to 4 of 05 §1.1 before the device joins: the platform secret and the device authority id are drawn in memory and
// every key is anchored to them with a dedicated credential (EnrollSetupKey, RemoveSetupKey, as for a new account).
// Pairing: BeginKeyPairing checks the inputs and the server's RP ID and resolves the account; StartKeyPairing starts
// the rendezvous with the chosen authority id and the keys' storage (05 §3 U carries it) and returns the code;
// AwaitPairing finishes it as before and stores a record of the security-key store. Recovery: StartRecovery as
// before, RecoverWithKeys switches it to keys, FinishRecovery joins with the code and the chosen authority id. The
// joined device opens with its keys from then on; a paired device registers its keys as passkey authorities (KS-13a)
// or takes a key that already is one (KS-13b, RegisterKeyAuthority); a recovered device keeps only its anchors until
// head confirmation (05 §3.1, CF-5).

// keyJoin is the part of an onboarding with security keys that outlives it in a pairing: the anchored keys, their
// checks and the choice "protect only this device" (05 §1.1 step 1).
type keyJoin struct {
	deviceOnly bool
	keys       []securityKeyRecord
	checks     map[logs.Hash]keyCheck
	names      map[logs.Hash]string
}

// storage is the storage value of the keys (07 KS-14c): "hardware" only if every key passed.
func (k *keyJoin) storage() string {
	if len(k.keys) == 0 {
		return logs.StorageSoftware
	}
	for _, c := range k.checks {
		if !c.Passed {
			return logs.StorageSoftware
		}
	}
	return logs.StorageHardware
}

// apply makes rec a record of the security-key store with the keys (07 KS-14a).
func (k *keyJoin) apply(rec *record) {
	rec.KeyStore, rec.StoreID = keyStoreKeys, ""
	rec.setKeys(k.keys, k.checks)
}

// sealChecks seals the copy of the keys' checks for the device holder (07 KS-9).
func (k *keyJoin) sealChecks(sk crypto.Secret, holder logs.ID) []byte {
	m := newKeyMarks()
	m.names = k.names
	for h := range k.checks {
		m.deviceOnly[h] = k.deviceOnly
	}
	return sealKeyChecks(sk, holder, k.checks, m)
}

// useKeys switches an onboarding to security keys: the platform secret and the device authority id are drawn in
// memory; nothing is written and no key is touched yet.
func (o *onboarding) useKeys(deviceOnly bool) {
	o.byKey, o.authority = true, logs.NewID()
	o.keyJoin = keyJoin{deviceOnly: deviceOnly, checks: map[logs.Hash]keyCheck{}, names: map[logs.Hash]string{}}
	o.ps = make(crypto.Secret, keystore.SecretSize)
	_, _ = rand.Read(o.ps) // crypto/rand never fails (Go >= 1.24)
}

// joinOptions are the account options of a device that joins with keys: the chosen authority id and the keys'
// storage.
func (a *App) joinOptions(o *onboarding) account.Options {
	opts := a.options(o.ps, o.name, a.cfg.Storage)
	opts.Storage, opts.Authority = o.storage(), o.authority
	return opts
}

// BeginKeyPairing starts a pairing of this installation as a new security-key device (05 §1.1, §3): the inputs and
// the server's RP ID as for a recovery (RI-8), the account of the handle, then the platform secret and the authority
// id in memory. deviceOnly keeps the keys locks of this device only.
func (a *App) BeginKeyPairing(ctx context.Context, req PairingRequest, deviceOnly bool) (KeySetup, error) {
	return setUp(a, ctx, func(ctx context.Context) (KeySetup, error) { return a.beginKeyPairingLocked(ctx, req, deviceOnly) })
}

func (a *App) beginKeyPairingLocked(ctx context.Context, req PairingRequest, deviceOnly bool) (KeySetup, error) {
	if a.cfg.SecurityKeys == nil {
		return KeySetup{}, CodeUnavailable
	}
	o, err := a.joinTarget(ctx, req.Server, req.Handle, req.DeviceName, req.RPID)
	if err != nil {
		return KeySetup{}, err
	}
	acct, err := a.cfg.Net.Resolve(ctx, o.server, o.handle)
	if err != nil {
		return KeySetup{}, err
	}
	o.mode, o.acct = modePair, acct
	o.useKeys(deviceOnly)
	a.onboard = o
	return a.keySetup(o), nil
}

// StartKeyPairing starts the rendezvous of a pairing with keys once at least one key is anchored (05 §3 steps 1–2,
// with the chosen authority id and the keys' storage in U) and returns the code; AwaitPairing finishes it.
func (a *App) StartKeyPairing(ctx context.Context) (PairingCode, error) {
	return setUp(a, ctx, func(ctx context.Context) (PairingCode, error) { return a.startKeyPairingLocked(ctx) })
}

func (a *App) startKeyPairingLocked(ctx context.Context) (PairingCode, error) {
	o, err := a.keyOnboarding()
	if err != nil {
		return PairingCode{}, err
	}
	if o.mode != modePair {
		return PairingCode{}, CodeNotFound
	}
	if len(o.keys) == 0 {
		return PairingCode{}, CodeInvalid
	}
	p, err := a.startRendezvous(ctx, o.server, o.acct, a.joinOptions(o))
	if err != nil {
		return PairingCode{}, err // the anchored keys stay: the user may try again
	}
	k := o.keyJoin
	p.handle, p.keys = o.handle, &k
	o.ps = nil // the pairing holds it now (startRendezvous)
	a.dropOnboarding(ctx)
	a.pairing = p
	return PairingCode{Code: p.code}, nil
}

// RecoverWithKeys switches the recovery that waits for its code (StartRecovery) to security keys (05 §1.1, §4):
// the platform secret and the authority id in memory; FinishRecovery then needs at least one anchored key.
func (a *App) RecoverWithKeys(deviceOnly bool) (KeySetup, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cfg.SecurityKeys == nil {
		return KeySetup{}, CodeUnavailable
	}
	o := a.onboard
	if o == nil || o.mode != modeRecover {
		return KeySetup{}, CodeNotFound
	}
	if o.byKey {
		return KeySetup{}, CodeInvalid // already with keys
	}
	o.useKeys(deviceOnly)
	return a.keySetup(o), nil
}

// recoverWithKeys joins with a code and the keys' authority id (05 §4 steps 3–7); a code that does not fit keeps the
// recovery and its anchored keys for another code.
func (a *App) recoverWithKeys(ctx context.Context, o *onboarding, code string) error {
	if len(o.keys) == 0 {
		return CodeInvalid
	}
	d, out, err := account.Recover(o.acct, account.RecoveryParams{Served: o.entries, Envelopes: o.envs, Code: code},
		a.joinOptions(o))
	if errors.Is(err, account.ErrCode) {
		return err
	}
	if err == nil {
		err = a.joinRecovered(ctx, o, d, out)
	}
	if err != nil {
		a.dropOnboarding(ctx)
	}
	return err
}

// Bindings of pairing and recovery with keys.

// BeginKeyPairing is App.BeginKeyPairing.
func (b *Bindings) BeginKeyPairing(req PairingRequest, deviceOnly bool) (KeySetup, error) {
	return run(b, func(ctx context.Context) (KeySetup, error) { return b.app.BeginKeyPairing(ctx, req, deviceOnly) })
}

// StartKeyPairing is App.StartKeyPairing.
func (b *Bindings) StartKeyPairing() (PairingCode, error) {
	return run(b, b.app.StartKeyPairing)
}

// RecoverWithKeys is App.RecoverWithKeys.
func (b *Bindings) RecoverWithKeys(deviceOnly bool) (KeySetup, error) {
	return run(b, func(context.Context) (KeySetup, error) { return b.app.RecoverWithKeys(deviceOnly) })
}
