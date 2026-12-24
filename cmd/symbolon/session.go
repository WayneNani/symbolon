package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// device is an opened device session: the device record, the restored account device, its sync engine and the
// server connection.
type device struct {
	e       *env
	h       *home
	f       *deviceFile
	kek     crypto.Secret
	d       *account.Device
	eng     *sync.Engine
	conn    Conn
	hold    *hold         // the lock on the data directory (lock.go)
	ps      crypto.Secret // the platform secret
	sk      crypto.Secret // K_state (07 §2.2), for local files beside the client state (health check, 10 HE-22)
	notices []sync.Notice
	// registrations: sign-ins at the server that the account log does not list (02 LC-2), from the last refresh
	registrations []sync.RegistrationFinding
	shared        []logs.ID               // vaults shared with the account whose logs grant it (synced by refresh)
	waiting       map[logs.ID]error       // own-directory vaults that wait for a release (03 AN-4), not synced by refresh
	pending       []logs.ID               // vaults left out because their owner is not accepted (05 SH-11)
	held          []logs.ID               // shared vaults that refresh could not sync (reanchorVaults)
	partial       bool                    // a command over all vaults left one out (everyVault)
	guard         *devicelayer.RelayGuard // the engine's transport: conn with the check of approved proposals (13 QU-4)
	scanned       bool                    // the transparency log was synced by this command (spec/20 TL-3b)
	rpid          string                  // the RP ID a new client state pins (07 RI-2); "" for the default or a stored state
}

// clock returns the env clock in seconds.
func (e *env) clock() uint64 { return uint64(e.now().Unix()) } //nolint:gosec // G115: the clock is after 1970

// openDevice opens the device of this directory: it signs in, takes the lock of the directory (lock.go), fetches and
// validates the account log, checks it against the persisted high-water mark (FR-2, CS-10: a log that does not contain
// it is a rollback or fork, before anything is restored), restores the device (account.Restore), opens the engine and
// refreshes every vault. A fork stops the command (FR-4); 'symbolon fork' compares the branches (openOwn).
func openDevice(ctx context.Context, e *env) (*device, error) {
	return openSession(ctx, e, onServed)
}

// openOwn opens the device for 'symbolon fork' (03 FR-5, OI-40): on the copy of its own branch that the client
// state keeps (07 CS-13), so that a served branch can be compared with it after a restart. It neither uploads nor
// refreshes; the caller syncs the account log. A state without a copy (written by an older version) falls back to
// the served log, on which a fork stops as in openDevice.
func openOwn(ctx context.Context, e *env) (*device, error) {
	return openSession(ctx, e, onOwn)
}

// opening says how a device is opened.
type opening int

const (
	onServed opening = iota // on the served account log
	onOwn                   // on the copy of the device's own branch (openOwn)
	anew                    // without the lost state, as an unconfirmed device (07 CS-23, 'status --new-state')
)

// openSession opens the device. What may ask the user or wait for the network before the state is read happens
// before the lock is taken: the key store's prompt and the sign-in.
func openSession(ctx context.Context, e *env, how opening) (*device, error) {
	h, err := homeDir(e)
	if err != nil {
		return nil, err
	}
	f, err := h.loadDevice()
	if err != nil {
		return nil, err
	}
	ps, err := loadPlatformSecret(ctx, e, h, f)
	if err != nil {
		return nil, err
	}
	k := kek(ps, f.Authority)
	saved, err := openSaved(k, f.Authority, f.Saved)
	if err != nil {
		return nil, err
	}
	keys, err := authorityKeys(k, saved)
	if err != nil {
		return nil, err
	}
	conn, err := e.net.SignIn(ctx, f.Server, f.Account, saved.Authority, keys)
	if err != nil {
		return nil, err
	}
	sk, err := sync.OpenStateKey(k, saved.Authority, f.StateKey)
	if err != nil {
		return nil, fmt.Errorf("%w: state key", account.ErrSaved)
	}
	hold, err := e.hold(ctx, h)
	if err != nil {
		return nil, err
	}
	s := &device{e: e, h: h, kek: k, conn: conn, sk: sk, ps: ps, hold: hold}
	x, err := s.load(ctx, how)
	if err != nil {
		return nil, err
	}
	hold.check = func() error { return x.recheck(ctx) }
	return x, nil
}

// load reads the device record, the client state and the journal as they are stored now and opens the device with
// them, in the session (key, connection) of s; the caller holds the lock. s stays as it is.
func (s *device) load(ctx context.Context, how opening) (*device, error) {
	f, err := s.h.loadDevice()
	if err != nil {
		return nil, err
	}
	saved, err := openSaved(s.kek, f.Authority, f.Saved)
	if err != nil {
		return nil, err
	}
	stored := sync.StoredRequired
	st := &sync.ClientState{}
	if how == anew {
		stored, saved.Status = sync.StoredNew, account.StatusUnconfirmed
	} else if st, err = loadState(s.h, s.sk, saved.Authority); err != nil {
		return nil, err
	}
	if s.eng != nil && st.Counter < s.eng.State().Counter {
		return nil, fmt.Errorf("%w: it is older than the one this process holds", sync.ErrStateChanged)
	}
	j, err := loadJournal(s.h)
	if err != nil {
		return nil, err
	}
	l, onCopy, err := accountLogOf(ctx, s.conn, f.Account, st, how == onOwn, j)
	if err != nil {
		return nil, err
	}
	d, applied, err := restoreWithJournal(l, saved, j,
		options(s.ps, registeredStorage(l, saved.Authority), f.Name, s.e.clock), s.kek)
	if err != nil {
		return nil, explainRestore(err, l, saved)
	}
	x := &device{e: s.e, h: s.h, f: f, kek: s.kek, d: d, conn: s.conn, sk: s.sk, ps: s.ps, hold: s.hold}
	if err := x.openEngine(stored); err != nil {
		return nil, err
	}
	if how == anew { // before the state: a run that ends in between finds the state still missing
		if err := x.save(); err != nil {
			return nil, err
		}
	}
	if onCopy { // a journal stays until the device runs on the served log again
		return x, x.eng.LoadAKChain(ctx, d) // names of authorities added under older epochs (printFork)
	}
	if err := x.settleJournal(ctx, j, applied); err != nil {
		return nil, err
	}
	if err := x.refresh(ctx); err != nil {
		return nil, err
	}
	if applied {
		return x, x.reanchor(ctx)
	}
	return x, nil
}

// recheck looks, after the lock was given up for a while and taken again, whether another process changed the state.
// If so the device is opened again for a command that allows it (hold.reopen), else that is the error.
func (x *device) recheck(ctx context.Context) error {
	err := x.eng.CheckStored()
	if !errors.Is(err, sync.ErrStateChanged) || !x.hold.reopen {
		return err
	}
	return x.reload(ctx)
}

// reload opens the device again from what is stored now, in place.
func (x *device) reload(ctx context.Context) error {
	fresh, err := x.load(ctx, onServed)
	if err != nil {
		return err
	}
	*x = *fresh
	return nil
}

// accountLogOf returns the account log to restore the device from: the served log if the journal holds this
// device's fork resolution and the server holds it (05 §5, OI-271: the switch is recorded when the journal is
// settled); else with own and a copy in the state, the copy of the device's own branch (07 CS-13, validated by
// AccountCopy), reported by onCopy; otherwise the served log, which must hold the persisted high-water mark (FR-2: a
// log that does not is a rollback or fork, checked before anything is restored).
func accountLogOf(ctx context.Context, conn Conn, acct logs.ID, st *sync.ClientState, own bool, j *journalFile) (
	*logs.AccountLog, bool, error) {
	if l, ok, err := devicelayer.ResolutionLog(ctx, conn, acct, st, j); ok || err != nil {
		return l, false, err
	}
	l, onCopy, err := devicelayer.AccountLog(ctx, conn, acct, st, own)
	if !errors.Is(err, sync.ErrFork) {
		return l, onCopy, err
	}
	if own {
		return nil, false, fmt.Errorf("%w; this device keeps no copy of its own branch yet (its state was written by "+
			"an older version), so it cannot compare the branches: resolve the fork with a recovery code on a device "+
			"whose branch the server serves", err)
	}
	return nil, false, fmt.Errorf("%w; writes are stopped (FR-4): 'symbolon fork' compares both branches", err)
}

// authorityKeys unwraps the device authority seed (DV-1) for the server sign-in.
func authorityKeys(k crypto.Secret, s *account.Saved) (*crypto.AuthorityKeys, error) {
	ad, _ := cbor.Marshal(struct {
		Authority logs.ID `cbor:"authority"`
	}{s.Authority})
	keys, err := crypto.UnwrapAuthority(k, "authority", ad, s.Local.AuthorityWrap)
	if err != nil {
		return nil, fmt.Errorf("%w: the device keys do not open with this platform secret", account.ErrSaved)
	}
	return keys, nil
}

func decodeEntries(raw [][]byte) ([]*logs.Entry, error) { return devicelayer.DecodeEntries(raw) }

// loadState returns the persisted client state. A device stores its first state before its record, so a missing one
// is lost (07 CS-23): sync.ErrStateMissing.
func loadState(h *home, sk crypto.Secret, holder logs.ID) (*sync.ClientState, error) {
	raw, err := h.syncStore().Load(sync.StateFile)
	if errors.Is(err, sync.ErrNotFound) {
		return nil, sync.ErrStateMissing
	}
	if err != nil {
		return nil, err
	}
	return sync.OpenState(sk, holder, raw)
}

// classify maps the freshness errors of core/logs to those of core/sync (both stay in the chain).
func classify(err error) error { return devicelayer.Classify(err) }

// errRemoved: the account log lists this device as removed.
const errRemoved cliError = "this device was removed from the account"

// explainRestore turns "this device is not an active authority" into a readable error.
func explainRestore(err error, l *logs.AccountLog, s *account.Saved) error {
	a, ok := l.Authority(s.Authority)
	if ok && a.Removed {
		return fmt.Errorf("%w (entry %d); delete the local directory and pair it again", errRemoved, a.RemovedAt)
	}
	return err
}

// openEngine opens the sync engine over the restored device; stored says what it expects of the stored state.
func (x *device) openEngine(stored sync.StoredState) error {
	saved := x.d.Saved()
	x.guard = &devicelayer.RelayGuard{Transport: x.conn}
	eng, err := sync.Open(sync.Config{Transport: x.guard, Store: x.h.syncStore(), StateKey: x.sk, Account: x.d,
		Holder: x.d.Authority(), Server: x.f.Server, Joined: string(saved.Joined), Status: string(saved.Status),
		Now: x.e.clock, Transparency: x.conn, Origin: strings.TrimSuffix(x.f.Server, "/"), RPID: x.rpid, Stored: stored,
		ConfirmBroken: x.confirmBroken})
	if err != nil {
		return err
	}
	x.eng, x.e.names = eng, x.personNames
	return nil
}

// refresh syncs the account log (the engine adopts a rotation by another device, OI-31), loads identity and keys
// (older AK epochs through the ak-prev chain), and syncs the personal vault and every secrets vault of the
// directory (SY-4: log, keys, heads).
func (x *device) refresh(ctx context.Context) error {
	n, err := x.eng.SyncAccount(ctx)
	if err != nil {
		return err
	}
	x.notices = n
	x.resumeRevocations(ctx)
	if err := x.eng.LoadIdentity(ctx, x.d); err != nil {
		return err
	}
	if err := x.layer().LoadKeyring(ctx); err != nil {
		return err
	}
	if err := x.completeRotation(ctx); err != nil {
		return err
	}
	x.resumeSharing(ctx)
	if _, err := x.eng.SyncVault(ctx, x.personal()); err != nil {
		return err
	}
	x.layer().ResumePersonalAnchor(ctx) // 05 RV-2a
	if err := x.pinOrgs(ctx); err != nil {
		return err
	}
	// Org logs before vaults: an org-owned vault validates only against an org log that does not wait for the own
	// anchor (VL-7, AN-1), so an interrupted re-anchoring completes the org anchors first (RV-2a).
	x.resumeOrgAnchors(ctx)
	dir, err := x.directory()
	if err != nil {
		return err
	}
	x.waiting = map[logs.ID]error{}
	for _, v := range dir {
		err := x.syncSecretsVault(ctx, v.id)
		if errors.Is(err, logs.ErrAnchorPending) {
			err = x.anchorVault(ctx, v.id)
		}
		if policyRefused(err) {
			fmtNotice(x.e, fmt.Sprintf("vault %s: %s", v.name, describe(err))) // 13 PO-4…PO-6: not used, not fatal
			continue
		}
		if errors.Is(err, logs.ErrAnchorPending) { // also devicelayer.ErrWaitsForRelease (03 AN-4: 'vault release')
			fmtNotice(x.e, fmt.Sprintf("vault %s: %s", v.name, describe(err))) // this vault alone, not fatal
			x.waiting[v.id] = err
			continue
		}
		if errors.Is(err, sync.ErrStateTooLarge) {
			fmtNotice(x.e, fmt.Sprintf("vault %s: %s", v.name, describe(err))) // 07 CS-22: this vault alone, not fatal
			x.waiting[v.id] = err
			continue
		}
		if err != nil && x.stops(ctx, "vault "+v.name, v.id, err) { // 04 HD-11: this vault alone, not fatal
			x.waiting[v.id] = err
			continue
		}
		if devicelayer.Damaged(err) { // this vault alone: a removal from it must stay possible (HD-12)
			fmtNotice(x.e, fmt.Sprintf("vault %s: %s", v.name, describe(err)))
			x.waiting[v.id] = err
			continue
		}
		if err != nil {
			return fmt.Errorf("vault %s: %w", v.name, err)
		}
		x.settleVault(ctx, "vault "+v.name, v.id)
	}
	if err := x.refreshShared(ctx); err != nil {
		return err
	}
	x.accessFollowups(ctx)
	if x.eng.TransparencyDue() {
		x.transparency(ctx)
	}
	if err := x.gossip(ctx); err != nil {
		return err
	}
	x.registrationNotice(ctx)
	x.emergencyNotice(ctx)
	return x.save()
}

// pinOrgs pins the orgs of the directory that this holder has no pin for, from their records (PN-4, OI-83;
// devicelayer.Session.PinOrgs).
func (x *device) pinOrgs(ctx context.Context) error { return x.layer().PinOrgs(ctx) }

// syncOrgs is the pre-rotation sync of the org logs before the recovery rotation (05 §4 step 9, §6 step 1): the
// position it validates is the one the re-anchoring compares with (03 AN-2, OI-83). A log the server no longer
// serves to the account (removed from the org), a log of an org that is not pinned and a log that waits for an
// anchor are left alone; any other failure stops before the rotation, which a later run completes.
func (x *device) syncOrgs(ctx context.Context) error {
	orgs, err := x.records(orgTag)
	if err != nil {
		return err
	}
	for _, r := range orgs {
		org, ok := idField(r, orgLabel)
		if !ok {
			continue
		}
		_, err := x.eng.SyncOrg(ctx, org)
		if err == nil || errors.Is(err, logs.ErrAnchorPending) || errors.Is(err, logs.ErrUnauthorised) ||
			orgRefused(err) {
			continue
		}
		return fmt.Errorf("org %s: %w", r.name, err)
	}
	return nil
}

// resumeSharing completes the follow-ups of interrupted sharing operations (05 SH-9; devicelayer).
func (x *device) resumeSharing(ctx context.Context) { x.layer().ResumeSharing(ctx) }

// resumeOrgAnchors completes an interrupted re-anchoring of org logs after this account rotated (03 AN-2;
// devicelayer).
func (x *device) resumeOrgAnchors(ctx context.Context) { x.layer().ResumeOrgAnchors(ctx) }

// refreshShared syncs the vaults shared with the account (05 §8). A vault that fails validation is reported and
// skipped, so that one shared vault cannot stop the use of the others; its error is shown on every run. A vault whose
// owner is not accepted (05 SH-11) is left out without a notice, which any server could cause: 'vault list' shows it.
func (x *device) refreshShared(ctx context.Context) error {
	ids, err := x.sharedVaults(ctx)
	if err != nil {
		return err
	}
	x.shared, x.held, x.pending = nil, nil, nil
	for _, v := range ids {
		// As the directory's vaults it gets the own anchor after a rotation first (AN-2, also one that an interrupted run
		// left out); one that only waits for a release (03 AN-4) is ErrWaitsForRelease.
		granted, err := x.layer().RefreshShared(ctx, v, true)
		if waits(err) {
			x.pending = append(x.pending, v)
			continue
		}
		if err != nil {
			x.held = append(x.held, v) // the re-anchoring after a rotation still visits it (reanchorVaults)
			if !x.stops(ctx, "shared vault "+shortID(v), v, err) {
				fmtNotice(x.e, fmt.Sprintf("shared vault %s: %s", shortID(v), x.explain(err)))
			}
			continue
		}
		if granted {
			x.settleVault(ctx, "shared vault "+shortID(v), v)
			x.shared = append(x.shared, v)
		}
	}
	return nil
}

// gossip runs the head cross-check between own devices (07 §7): fetch and compare, then upload at most hourly.
// Only confirmed devices take part. A vault that waits is left out and named; the next run compares it.
func (x *device) gossip(ctx context.Context) error {
	if x.d.Status() != account.StatusConfirmed {
		return nil
	}
	if err := x.eng.CheckGossip(ctx, x.d.AK(), x.d.AKEpoch()); err != nil {
		return err
	}
	for _, v := range x.eng.Uncompared() {
		fmtNotice(x.e, fmt.Sprintf("vault %s: not compared with your other devices yet: it waits for the next sync of "+
			"another member or device", shortID(v)))
	}
	_, err := x.eng.PublishGossip(ctx, x.d.AK(), x.d.AKEpoch())
	return err
}

// personal returns the personal vault id.
func (x *device) personal() logs.ID {
	pv, _ := x.d.Log().PersonalVault()
	return pv
}

// save writes the device record with the current saved device state. It always writes: Saved carries fresh wraps
// of the device keys (random nonces), so two encodings never compare equal. The record belongs to the client state: if
// another process changed that one, neither is overwritten (07 CS-4a).
func (x *device) save() error {
	if err := x.eng.CheckStored(); err != nil {
		return err
	}
	x.f.Saved = sealSaved(x.kek, x.f.Authority, x.d.Saved().Encode())
	return x.h.saveDevice(x.f)
}

// writable refuses writes on an unconfirmed device (UC-2) or after a fork (FR-4).
func (x *device) writable() error {
	if x.d.Status() != account.StatusConfirmed {
		return fmt.Errorf("%w: this device is unconfirmed; run 'symbolon confirm' (UC-2)", logs.ErrUnconfirmed)
	}
	if x.d.Forked() {
		return fmt.Errorf("%w: the account log forked; writes are stopped (FR-4)", logs.ErrFork)
	}
	return nil
}

// publish stores an account operation's output and records the new device state.
func (x *device) publish(ctx context.Context, out *account.Output) error {
	if err := x.eng.Publish(ctx, out); err != nil {
		return err
	}
	return x.save()
}

// waitFor polls fn every 2 seconds until it reports done, rendezvousTimeout passes or ctx ends. Between the polls the
// command does not hold the lock of the data directory.
func waitFor(ctx context.Context, e *env, fn func() (bool, error)) error {
	deadline := e.now().Add(rendezvousTimeout)
	for {
		done, err := fn()
		if err != nil {
			return err
		}
		if done {
			return nil
		}
		if !e.now().Before(deadline) {
			return cliError("timed out waiting for the other device")
		}
		if err := e.unlocked(func() error { return e.sleep(ctx, 2*time.Second) }); err != nil {
			return err
		}
	}
}

// anchorVault re-anchors a vault whose log or heads wait for an anchor of the own account (AN-1), found by a sync
// after the account rotated. Only a writable device writes; others report the pending anchor.
func (x *device) anchorVault(ctx context.Context, vault logs.ID) error {
	return x.layer().AnchorVault(ctx, vault)
}

// settleVault completes what earlier operations left open in a synced vault (devicelayer): the empty head that a
// rotation of the account left out while the vault waited for a release (AnchorOwed, 03 AN-2, AN-4), the vault rotation
// a removal left out and the closing head after it (SettleVault, 05 RV-7, 04 HD-10). A failure, and a rotation that
// only another account can append, is reported on every run, not fatal.
func (x *device) settleVault(ctx context.Context, name string, vault logs.ID) {
	l := x.layer()
	for _, err := range []error{l.AnchorOwed(ctx, vault), l.SettleVault(ctx, vault)} {
		if err != nil {
			fmtNotice(x.e, fmt.Sprintf("%s: %s", name, x.explain(err)))
		}
	}
}
