package vaultapp

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/fxamacker/cbor/v2"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/ctap"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// Account creation with a security key (05 §1.1 steps 1–6, 07 KS-14, KS-14f). BeginKeySetup checks the inputs as
// StartAccount does and draws the platform secret and the device authority id, in memory only. EnrollSetupKey anchors
// the one connected key to them with a dedicated credential (KS-14c, four touches), up to maxKeys keys;
// RemoveSetupKey drops one again. FinishKeySetup creates the account locally (storage "hardware" only if every key
// passed KS-14c) with its signed recovery codes and returns the sheet. ConfirmAccount takes a code typed back, writes
// the setup journal and the device record, and only then creates the account at the server: no account exists there
// before this device can open itself again (review H3). An unlock with a key resumes a setup whose journal is still
// there; CancelSetup discards one whose invite or sign-in the server refused. Unless the user chose "protect only this
// device", the keys become passkey authorities of the account afterwards (step 7, RegisterKeyAuthority, KS-13a);
// until then each key is a dedicated lock of this device.

// CodeSetupRefused: the server refused the invite and this device cannot sign in to the account either, so the setup
// never reached the server; the user may discard it (CancelSetup) and start again.
const CodeSetupRefused Code = "setup-refused"

// fileSetup is the sealed setup journal of a new account (05 §1.1 step 5), empty or absent once it is at the server.
// fileSetupRefused marks a setup whose last attempt the server refused (CancelSetup may discard it); it holds no
// secret, and it survives a restart of the app.
const (
	fileSetup        = "setup"
	fileSetupRefused = "setup-refused"
)

// SetupKey is a key anchored to a new account's device.
type SetupKey struct {
	// ID identifies the key for RemoveSetupKey.
	ID string `json:"id"`
	// Name is the user's name of the key (NameSetupKey), "" without one.
	Name string `json:"name"`
	// Confirmed: the attestation check of 05 SK-4a confirmed the key's origin (KS-14c 3).
	Confirmed bool `json:"confirmed"`
	// Model is the model name of a confirmed key, else "".
	Model string `json:"model"`
}

// KeySetup is the state of a setup with security keys.
type KeySetup struct {
	Keys []SetupKey `json:"keys"`
	// Max is the most keys one device can have (07 KS-9).
	Max int `json:"max"`
	// Storage is what the device will register (02 DV-2): "hardware" when every key passed KS-14c, else "software"
	// (and "software" before the first key).
	Storage string `json:"storage"`
}

// setupJournal is what the server needs of a new account that this device stored before contacting it, sealed under
// the state key (07 §2.2).
type setupJournal struct {
	V       uint64              `cbor:"v"`
	Invite  string              `cbor:"invite"`
	RPID    string              `cbor:"rp_id"`
	Storage string              `cbor:"storage"`
	Output  devicelayer.Journal `cbor:"output"`
	Codes   devicelayer.Journal `cbor:"codes"`
	Checks  []keyCheckEntry     `cbor:"checks"`
	// DeviceOnly: the user chose "protect only this device" (05 §1.1 step 1): the keys stay dedicated locks.
	DeviceOnly bool `cbor:"device_only,omitempty"`
}

// setupAD is the associated data of the setup journal. This file encodes in field order, not in the canonical order of
// core/cbor (01 EN-1), so devicelayer.OpenFile does not open a journal that is already stored.
func setupAD(holder logs.ID) []byte {
	ad, _ := cbor.Marshal(struct {
		Holder  logs.ID `cbor:"holder"`
		File    string  `cbor:"file"`
		Counter uint64  `cbor:"counter"`
	}{holder, fileSetup, 0})
	return ad
}

func (a *App) keySetup(o *onboarding) KeySetup {
	out := KeySetup{Keys: []SetupKey{}, Max: maxKeys, Storage: o.storage()}
	for _, e := range o.keys {
		c := o.checks[logs.HashOf(e.Credential)]
		k := SetupKey{ID: e.id(), Name: o.names[logs.HashOf(e.Credential)], Confirmed: c.Passed}
		if c.Passed {
			k.Model = a.cfg.Attestation.Model(c.AAGUID)
		}
		out.Keys = append(out.Keys, k)
	}
	return out
}

// BeginKeySetup starts a new account with security keys (05 §1.1 step 1): the inputs as StartAccount, then the
// platform secret and the authority id, both in memory. deviceOnly is the choice "protect only this device": the keys
// stay dedicated locks and step 7 is not offered for them. Nothing is written and no key is touched yet.
func (a *App) BeginKeySetup(ctx context.Context, req AccountRequest, deviceOnly bool) (KeySetup, error) {
	return setUp(a, ctx, func(ctx context.Context) (KeySetup, error) { return a.beginKeySetupLocked(ctx, req, deviceOnly) })
}

func (a *App) beginKeySetupLocked(ctx context.Context, req AccountRequest, deviceOnly bool) (KeySetup, error) {
	if a.cfg.SecurityKeys == nil {
		return KeySetup{}, CodeUnavailable
	}
	o, err := a.joinTarget(ctx, req.Server, req.Handle, req.DeviceName, req.RPID)
	if err != nil {
		return KeySetup{}, err
	}
	o.invite = strings.TrimSpace(req.Invite)
	if o.invite == "" {
		return KeySetup{}, CodeInvalid
	}
	o.useKeys(deviceOnly)
	a.onboard = o
	return a.keySetup(o), nil
}

// keyOnboarding returns the setup with keys that has not created its account yet.
func (a *App) keyOnboarding() (*onboarding, error) {
	o := a.onboard
	if o == nil || !o.byKey || o.d != nil {
		return nil, CodeNotFound
	}
	return o, nil
}

// EnrollSetupKey anchors the one connected key (05 §1.1 steps 2–4, 07 KS-14f): KS-14c 1, the PIN once, a dedicated
// credential, the measurement and the probe unlock. A key whose origin is not confirmed is anchored too; the UI warns
// (SK-4a) and RemoveSetupKey takes it back.
func (a *App) EnrollSetupKey(ctx context.Context, pin string) (KeySetup, error) {
	a.mu.Lock()
	o, err := a.keyOnboarding()
	if err == nil && len(o.keys) >= maxKeys {
		err = CodeInvalid
	}
	var end func()
	if err == nil {
		ctx, end, err = a.beginKeyCeremony(ctx)
	}
	if err != nil {
		a.mu.Unlock()
		return KeySetup{}, err
	}
	rp, err := ctap.NewRP(o.rp)
	invariant(err) // joinTarget checked the RP ID (rpid.Check, the only check of NewRP)
	authority, ps, entries := o.authority, bytes.Clone(o.ps), slices.Clone(o.keys)
	a.mu.Unlock()
	e, check, err := a.enrolConnected(ctx, rp, authority, ps, entries, pin)
	clear(ps)
	end()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.onboard != o || o.d != nil {
		return KeySetup{}, CodeNotFound // cancelled or finished meanwhile: nothing is kept
	}
	if err != nil {
		return KeySetup{}, err
	}
	o.keys = append(o.keys, *e)
	o.checks[logs.HashOf(e.Credential)] = check
	return a.keySetup(o), nil
}

// RemoveSetupKey drops an anchored key before the account exists; its credential stays on the key unused.
func (a *App) RemoveSetupKey(id string) (KeySetup, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	o, err := a.keyOnboarding()
	if err != nil {
		return KeySetup{}, err
	}
	i := slices.IndexFunc(o.keys, func(e securityKeyRecord) bool { return e.id() == id })
	if i < 0 {
		return KeySetup{}, CodeNotFound
	}
	h := logs.HashOf(o.keys[i].Credential)
	delete(o.checks, h)
	delete(o.names, h)
	o.keys = slices.Delete(o.keys, i, i+1)
	return a.keySetup(o), nil
}

// NameSetupKey names an anchored key; "" takes the name away.
func (a *App) NameSetupKey(id, name string) (KeySetup, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	o, err := a.keyOnboarding()
	if err != nil {
		return KeySetup{}, err
	}
	i := slices.IndexFunc(o.keys, func(e securityKeyRecord) bool { return e.id() == id })
	if i < 0 {
		return KeySetup{}, CodeNotFound
	}
	name, ok := devicelayer.AuthorityName(name)
	if !ok && name != "" {
		return KeySetup{}, CodeInvalid
	}
	o.names[logs.HashOf(o.keys[i].Credential)] = name
	return a.keySetup(o), nil
}

// FinishKeySetup creates the account locally (05 §1.1 step 5; §1 steps 1, 2, 4, 5) with the chosen authority id and
// the keys' storage, signs a new recovery-code set and returns its sheet once. Nothing is written yet.
func (a *App) FinishKeySetup() (RecoverySheet, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	o, err := a.keyOnboarding()
	if err != nil {
		return RecoverySheet{}, err
	}
	if o.mode != modeCreate {
		return RecoverySheet{}, CodeNotFound // a pairing or a recovery with keys
	}
	if len(o.keys) == 0 {
		return RecoverySheet{}, CodeInvalid
	}
	opts := a.options(o.ps, o.name, a.cfg.Storage)
	opts.Storage, opts.Authority = o.storage(), o.authority
	d, out, err := account.Create(opts)
	invariant(err) // a 32-byte secret, a checked name and storage
	set := account.NewRecoverySet()
	codes, _, err := d.ReplaceRecoveryCodesWith(set, nil)
	invariant(err) // a new account's only device is confirmed and has no code yet
	o.d, o.out, o.set, o.codes = d, out, set, codes
	return RecoverySheet{Codes: set.Codes(), Server: o.server, Handle: o.handle,
		Fingerprint: crypto.Fingerprint(d.Log().GenesisKid()), RPID: o.rp}, nil
}

// storeSetup writes the setup journal, then the device record (05 §1.1 step 5): from then on the device opens with
// its keys, and an unlock resumes the setup.
func (a *App) storeSetup(o *onboarding) (*record, error) {
	k, err := account.DeviceKEK(o.ps, o.authority)
	invariant(err) // a 32-byte platform secret
	sk, wrap, err := sync.NewStateKey(k, o.authority)
	invariant(err) // KEK_dev is 32 bytes
	defer sk.Wipe()
	rec := &record{V: recordVersion, Server: o.server, Handle: o.handle, Account: o.d.Log().Account(), Name: o.name,
		Authority: o.authority, KeyStore: keyStoreKeys, StateKey: wrap,
		Saved: devicelayer.SealSaved(k, o.authority, o.d.Saved().Encode())}
	o.apply(rec)
	j := setupJournal{V: 1, Invite: o.invite, RPID: o.rp, Storage: o.storage(), Output: devicelayer.JournalOf(o.out),
		Codes: devicelayer.JournalOf(o.codes), Checks: []keyCheckEntry{}, DeviceOnly: o.deviceOnly}
	for h, c := range o.checks {
		j.Checks = append(j.Checks, keyCheckEntry{Credential: h, Check: c, Name: o.names[h]})
	}
	slices.SortFunc(j.Checks, func(x, y keyCheckEntry) int { return bytes.Compare(x.Credential[:], y.Credential[:]) })
	raw, _ := cbor.Marshal(j) // fixed types always encode
	ct, _ := crypto.CAEADSeal(sk, "client-state", setupAD(o.authority), raw)
	if err := a.resetDirs(); err != nil {
		return nil, err
	}
	if err := a.files().Save(fileSetup, ct); err != nil {
		return nil, err
	}
	if err := a.saveRecord(rec); err != nil {
		_ = a.files().Save(fileSetup, []byte{})
		return nil, err
	}
	return rec, nil
}

// pendingSetup reports whether the device's setup journal is still there (its account may not be at the server).
func (a *App) pendingSetup() bool {
	raw, err := a.files().Load(fileSetup)
	return err == nil && len(raw) > 0
}

// loadSetup opens the setup journal of rec under its state key; nil when there is none.
func (a *App) loadSetup(rec *record, sk crypto.Secret) (*setupJournal, error) {
	raw, err := a.files().Load(fileSetup)
	if errors.Is(err, sync.ErrNotFound) || err == nil && len(raw) == 0 {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var j setupJournal
	pt, err := crypto.CAEADOpen(sk, "client-state", setupAD(rec.Authority), raw)
	if err == nil {
		err = cbor.Unmarshal(pt, &j)
	}
	if err != nil || j.V != 1 || len(j.Output.Account) == 0 {
		return nil, sync.ErrState
	}
	return &j, nil
}

// resumeSetup brings a stored setup to the server (05 §1.1 step 6) and opens the device: CreateAccount with the
// invite; if that fails, the device signs in with its authority (the account may exist from an earlier attempt whose
// answer was lost). Everything is uploaded again (the uploads repeat the same entries), the keys' checks are sealed,
// the record is stored and the journal is cleared. A refusal of both is CodeSetupRefused; an unreachable server
// leaves the setup for the next unlock.
func (a *App) resumeSetup(ctx context.Context, rec *record, ps, k crypto.Secret, saved *account.Saved,
	j *setupJournal, sk crypto.Secret) (*session, error) {
	out, err := j.Output.Output()
	if err != nil {
		return nil, sync.ErrState
	}
	codes, err := j.Codes.Output()
	if err != nil {
		return nil, sync.ErrState
	}
	keys, err := devicelayer.AuthorityKeys(k, saved)
	if err != nil {
		return nil, err
	}
	// Only a refusal of this attempt lets CancelSetup discard the setup.
	if err := a.markRefused(false); err != nil {
		return nil, err
	}
	conn, cerr := a.cfg.Net.CreateAccount(ctx, rec.Server, j.Invite, rec.Handle, out.Account[0], keys)
	if cerr != nil {
		var err error
		conn, err = a.cfg.Net.SignIn(ctx, rec.Server, rec.Account, rec.Authority, keys)
		switch {
		case err == nil:
		case unreachable(err) || unreachable(cerr) || ctx.Err() != nil:
			return nil, CodeUnavailable // not reached, or a lock ended the attempt: neither is a refusal
		default:
			return nil, errors.Join(CodeSetupRefused, a.markRefused(true))
		}
	}
	// The genesis again (CreateAccount stored it; the same entry repeats), so that the served log holds it.
	g := out.Account[0]
	if err := conn.AppendLog(ctx, g.Log, sync.Append{Seq: g.Seq, Prev: g.Prev, Hash: g.Hash(), Bytes: g.Encode()}); err != nil {
		return nil, err
	}
	l, err := devicelayer.FetchAccountLog(ctx, conn, rec.Account)
	if err != nil {
		return nil, err
	}
	opts := a.options(ps, rec.Name, a.cfg.Storage)
	opts.Storage = j.Storage
	d, err := account.Restore(l, saved, opts)
	if err != nil {
		return nil, err
	}
	checks, marks := map[logs.Hash]keyCheck{}, newKeyMarks()
	for _, c := range j.Checks {
		checks[c.Credential] = c.Check
		marks.deviceOnly[c.Credential] = j.DeviceOnly
		marks.names[c.Credential] = c.Name
	}
	if err := a.resetDirs(); err != nil {
		return nil, err
	}
	if err := a.files().Save(fileKeyChecks, sealKeyChecks(sk, rec.Authority, checks, marks)); err != nil {
		return nil, err
	}
	s, err := a.newSession(rec, k, sk, d, conn, j.RPID, sync.StoredNew)
	if err != nil {
		return nil, err
	}
	if err := s.eng.Publish(ctx, &account.Output{Account: out.Account, Envelopes: out.Envelopes,
		Blobs: out.Blobs}); err != nil {
		return nil, err
	}
	if err := publishVault(ctx, s, conn, out.Vault); err != nil {
		return nil, err
	}
	if err := s.eng.Publish(ctx, codes); err != nil {
		return nil, err
	}
	if _, err := s.eng.LoadKeyring(ctx, d); err != nil {
		return nil, err
	}
	if err := s.save(); err != nil {
		return nil, err
	}
	return s, a.files().Save(fileSetup, []byte{})
}

// publishVault uploads the personal vault's genesis. A vault that exists from an earlier attempt (CreateVault
// conflicts) gets the same entries again, which the server takes as repeats, and is synced.
func publishVault(ctx context.Context, s *session, conn Conn, entries []*logs.Entry) error {
	id := entries[0].Log.ID
	err := s.eng.AppendVault(ctx, id, entries)
	if !errors.Is(err, sync.ErrConflict) {
		return err
	}
	for _, en := range entries {
		if err := conn.AppendLog(ctx, en.Log, sync.Append{Seq: en.Seq, Prev: en.Prev, Hash: en.Hash(),
			Bytes: en.Encode()}); err != nil {
			return err
		}
	}
	return s.eng.SyncVaultLog(ctx, id)
}

// discardSetup deletes a stored setup that the server refused (05 §1.1 step 6, CancelSetup): the record, the
// journal and the local state. Only while locked, after the refusal, and while the journal is there.
func (a *App) discardSetup() error {
	if a.s != nil || !a.setupWasRefused() || !a.pendingSetup() {
		return nil
	}
	if err := a.resetDirs(); err != nil {
		return err
	}
	// The record first: once it is gone the device is new, and a journal or a mark left by a failure after it is
	// ignored (the next setup overwrites both); a failure before it keeps the setup discardable.
	if err := os.Remove(filepath.Join(a.dir, fileDevice)); err != nil {
		return err
	}
	if err := a.files().Save(fileSetup, []byte{}); err != nil {
		return err
	}
	return a.markRefused(false)
}

// markRefused records whether the server refused the last attempt of the stored setup, in memory and on disk.
func (a *App) markRefused(refused bool) error {
	a.setupRefused = refused
	if refused {
		return a.files().Save(fileSetupRefused, []byte{1})
	}
	if err := os.Remove(filepath.Join(a.dir, fileSetupRefused)); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// setupWasRefused reports a refusal of the last attempt, also one before a restart of the app.
func (a *App) setupWasRefused() bool {
	if a.setupRefused {
		return true
	}
	raw, err := a.files().Load(fileSetupRefused)
	return err == nil && len(raw) > 0
}

// Bindings of the setup with keys.

// BeginKeySetup is App.BeginKeySetup.
func (b *Bindings) BeginKeySetup(req AccountRequest, deviceOnly bool) (KeySetup, error) {
	return run(b, func(ctx context.Context) (KeySetup, error) { return b.app.BeginKeySetup(ctx, req, deviceOnly) })
}

// EnrollSetupKey is App.EnrollSetupKey.
func (b *Bindings) EnrollSetupKey(pin string) (KeySetup, error) {
	return run(b, func(ctx context.Context) (KeySetup, error) { return b.app.EnrollSetupKey(ctx, pin) })
}

// NameSetupKey is App.NameSetupKey.
func (b *Bindings) NameSetupKey(id, name string) (KeySetup, error) {
	return run(b, func(context.Context) (KeySetup, error) { return b.app.NameSetupKey(id, name) })
}

// RemoveSetupKey is App.RemoveSetupKey.
func (b *Bindings) RemoveSetupKey(id string) (KeySetup, error) {
	return run(b, func(context.Context) (KeySetup, error) { return b.app.RemoveSetupKey(id) })
}

// FinishKeySetup is App.FinishKeySetup.
func (b *Bindings) FinishKeySetup() (RecoverySheet, error) {
	return run(b, func(context.Context) (RecoverySheet, error) { return b.app.FinishKeySetup() })
}
