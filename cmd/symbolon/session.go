package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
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
	sk      crypto.Secret // K_state (07 §2.2), for local files beside the client state (health check, 10 HE-22)
	notices []sync.Notice
	shared  []logs.ID // vaults shared with the account whose logs grant it (synced by refresh)
}

// clock returns the env clock in seconds.
func (e *env) clock() uint64 { return uint64(e.now().Unix()) }

// openDevice opens the device of this directory: it signs in, fetches and validates the account log, checks it
// against the persisted high-water mark (FR-2, CS-10: a log that does not contain it is a rollback or fork, before
// anything is restored), restores the device (account.Restore), opens the engine and refreshes every vault. A fork
// stops the command (FR-4); 'symbolon fork' compares the branches (openOwn).
func openDevice(ctx context.Context, e *env) (*device, error) {
	return openSession(ctx, e, false)
}

// openOwn opens the device for 'symbolon fork' (03 FR-5, OI-40): on the copy of its own branch that the client
// state keeps (07 CS-13), so that a served branch can be compared with it after a restart. It neither uploads nor
// refreshes; the caller syncs the account log. A state without a copy (written by an older version) falls back to
// the served log, on which a fork stops as in openDevice.
func openOwn(ctx context.Context, e *env) (*device, error) {
	return openSession(ctx, e, true)
}

// openSession opens the device on the served log, or with own on the copy of its branch (openOwn).
func openSession(ctx context.Context, e *env, own bool) (*device, error) {
	h, err := homeDir(e)
	if err != nil {
		return nil, err
	}
	f, err := h.loadDevice()
	if err != nil {
		return nil, err
	}
	ps, err := h.platformSecret()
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
	st, err := loadState(h, sk, saved.Authority)
	if err != nil {
		return nil, err
	}
	l, onCopy, err := accountLogOf(ctx, conn, f.Account, st, own)
	if err != nil {
		return nil, err
	}
	j, err := loadJournal(h)
	if err != nil {
		return nil, err
	}
	d, applied, err := restoreWithJournal(l, saved, j, options(ps, f.Name, e.clock), k)
	if err != nil {
		return nil, explainRestore(err, l, saved)
	}
	x := &device{e: e, h: h, f: f, kek: k, d: d, conn: conn, sk: sk}
	if err := x.openEngine(sk); err != nil {
		return nil, err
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

// accountLogOf returns the account log to restore the device from: with own and a copy in the state, the copy of
// the device's own branch (07 CS-13, validated by AccountCopy), reported by onCopy; otherwise the served log, which
// must hold the persisted high-water mark (FR-2: a log that does not is a rollback or fork, checked before anything
// is restored).
func accountLogOf(ctx context.Context, conn Conn, acct logs.ID, st *sync.ClientState, own bool) (*logs.AccountLog,
	bool, error) {
	if own {
		l, err := st.AccountCopy()
		if err != nil {
			return nil, false, err
		}
		if l != nil {
			return l, true, nil
		}
	}
	l, err := fetchAccountLog(ctx, conn, acct)
	if err != nil {
		return nil, false, err
	}
	err = checkMark(st, l)
	if !errors.Is(err, sync.ErrFork) {
		return l, false, err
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
	seed, err := crypto.Unwrap(k, "authority", ad, s.Local.AuthorityWrap)
	if err != nil {
		return nil, fmt.Errorf("%w: the device keys do not open with this platform secret", account.ErrSaved)
	}
	defer seed.Wipe()
	return crypto.AuthorityKeysFromSeed(seed)
}

// fetchAccountLog fetches an account log from genesis and validates it (LV, AL).
func fetchAccountLog(ctx context.Context, t sync.Transport, acct logs.ID) (*logs.AccountLog, error) {
	raw, err := t.GetLog(ctx, logs.LogID{Kind: logs.KindAccount, ID: acct}, 0)
	if err != nil {
		return nil, err
	}
	entries, err := decodeEntries(raw)
	if err != nil {
		return nil, err
	}
	return logs.ReplayAccount(acct, entries)
}

func decodeEntries(raw [][]byte) ([]*logs.Entry, error) {
	out := make([]*logs.Entry, 0, len(raw))
	for _, b := range raw {
		en, err := logs.Decode(b)
		if err != nil {
			return nil, err
		}
		out = append(out, en)
	}
	return out, nil
}

// loadState returns the persisted client state, or an empty one for a device that has not stored a state yet.
func loadState(h *home, sk crypto.Secret, holder logs.ID) (*sync.ClientState, error) {
	raw, err := h.syncStore().Load(sync.StateFile)
	if errors.Is(err, sync.ErrNotFound) {
		return &sync.ClientState{}, nil
	}
	if err != nil {
		return nil, err
	}
	return sync.OpenState(sk, holder, raw)
}

// checkMark compares a freshly validated account log with the high-water mark of the persisted client state.
func checkMark(st *sync.ClientState, l *logs.AccountLog) error {
	if st.Logs.Account.Hash == (logs.Hash{}) {
		return nil
	}
	if err := l.Contains(st.Logs.Account); err != nil {
		return classify(err)
	}
	return nil
}

// classify maps the freshness errors of core/logs to those of core/sync (both stay in the chain).
func classify(err error) error {
	if errors.Is(err, logs.ErrRollback) {
		return fmt.Errorf("%w: %w", sync.ErrRollback, err)
	}
	if errors.Is(err, logs.ErrFork) {
		return fmt.Errorf("%w: %w", sync.ErrFork, err)
	}
	return err
}

// explainRestore turns "this device is not an active authority" into a readable error.
func explainRestore(err error, l *logs.AccountLog, s *account.Saved) error {
	a, ok := l.Authority(s.Authority)
	if ok && a.Removed {
		return cliError("this device was removed from the account (entry " + fmt.Sprint(a.RemovedAt) +
			"); delete the local directory and pair it again")
	}
	return err
}

// openEngine opens the sync engine over the restored device.
func (x *device) openEngine(sk crypto.Secret) error {
	saved := x.d.Saved()
	eng, err := sync.Open(sync.Config{Transport: x.conn, Store: x.h.syncStore(), StateKey: sk, Account: x.d,
		Holder: x.d.Authority(), Server: x.f.Server, Joined: string(saved.Joined), Status: string(saved.Status),
		Now: x.e.clock})
	if err != nil {
		return err
	}
	x.eng = eng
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
	if _, err := x.eng.LoadKeyring(ctx, x.d); err != nil {
		return err
	}
	if err := x.completeRotation(ctx); err != nil {
		return err
	}
	x.resumeSharing(ctx)
	if _, err := x.eng.SyncVault(ctx, x.personal()); err != nil {
		return err
	}
	if err := x.pinOrgs(ctx); err != nil {
		return err
	}
	dir, err := x.directory()
	if err != nil {
		return err
	}
	for _, v := range dir {
		err := x.syncSecretsVault(ctx, v.id)
		if errors.Is(err, logs.ErrAnchorPending) {
			err = x.anchorVault(ctx, v.id)
		}
		if policyRefused(err) {
			fmtNotice(x.e, fmt.Sprintf("vault %s: %s", v.name, describe(err))) // 13 PO-4…PO-6: not used, not fatal
			continue
		}
		if err != nil {
			return fmt.Errorf("vault %s: %w", v.name, err)
		}
	}
	if err := x.refreshShared(ctx); err != nil {
		return err
	}
	x.resumeOrgAnchors(ctx)
	x.accessFollowups(ctx)
	if err := x.gossip(ctx); err != nil {
		return err
	}
	x.emergencyNotice(ctx)
	return x.save()
}

// pinOrgs pins the orgs of the directory that this holder has no pin for, from their records (PN-4, 07 §2): a device
// that joined without a handover (recovery code with CF-5, emergency secret) holds no org pins, and org-owned vaults
// and the re-anchoring after the recovery rotation need them (OI-83). An org pinned already keeps its pin. Devices
// that created the account or joined by pairing hold their pins already and do not read the records again.
func (x *device) pinOrgs(ctx context.Context) error {
	if x.d.Joined() != account.JoinedRecovery {
		return nil
	}
	orgs, err := x.records(orgTag)
	if err != nil {
		return err
	}
	for _, r := range orgs {
		ref, ok := orgRef(r)
		if !ok {
			continue
		}
		if _, pinned := x.eng.OrgPin(ref.Org); pinned {
			continue
		}
		if err := x.eng.PinOrg(ctx, ref); err != nil {
			return err
		}
	}
	return nil
}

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

// orgRefused reports whether the server refused an org log to the account: it is no longer a member (RV-3).
func orgRefused(err error) bool {
	return errors.Is(err, sync.ErrForbidden) || errors.Is(err, sync.ErrNotFound)
}

// resumeSharing completes the follow-ups of interrupted sharing operations (TK envelopes, mirror changes; 05 SH-9) on a
// device that may write. A follow-up that fails is kept for the next run and reported, not fatal.
func (x *device) resumeSharing(ctx context.Context) {
	if x.writable() != nil {
		return
	}
	if len(x.eng.Outbox()) == 0 {
		return
	}
	n, err := x.eng.Resume(ctx)
	if n > 0 {
		fmtNotice(x.e, fmt.Sprintf("completed %d pending sharing step(s) of an interrupted operation", n))
	}
	if err != nil {
		fmtNotice(x.e, "pending sharing steps remain: "+describe(err))
	}
}

// resumeRevocations performs the server-side revocations of removed authorities that an earlier run left pending
// (05 RV-5), decided by the account log just synced. A revocation that fails is kept for the next run and reported,
// not fatal.
func (x *device) resumeRevocations(ctx context.Context) {
	if len(x.eng.Revocations()) == 0 {
		return
	}
	n, err := x.eng.RevokeRemoved(ctx, x.conn)
	if n > 0 {
		fmtNotice(x.e, fmt.Sprintf("revoked %d removed authority(ies) at the server (sessions ended)", n))
	}
	if err != nil {
		fmtNotice(x.e, "server-side revocation pending: "+describe(err))
	}
}

// resumeOrgAnchors completes an interrupted re-anchoring of org logs after this account rotated (03 AN-2, 05 §6
// step 5): an org log that waits for an anchor (AN-1) because it holds an entry signed by a superseded identity of
// the own account and none signed by the current one after it gets the anchor (AnchorOrg, which also refuses objects
// of the superseded identity after the position validated before, ErrStaleIdentity). Logs that wait for another
// account's anchor are left alone, a member that is no admin cannot anchor, and failures are reported, not fatal.
func (x *device) resumeOrgAnchors(ctx context.Context) {
	if x.writable() != nil {
		return
	}
	orgs, err := x.records(orgTag)
	if err != nil {
		return
	}
	for _, r := range orgs {
		org, ok := idField(r, orgLabel)
		if !ok {
			continue
		}
		if _, err := x.eng.SyncOrg(ctx, org); !errors.Is(err, logs.ErrAnchorPending) {
			continue
		}
		if !x.ownAnchorPending(ctx, logs.LogID{Kind: logs.KindOrg, ID: org}) {
			continue
		}
		err := x.eng.AnchorOrg(ctx, x.d, org)
		if err != nil && !errors.Is(err, logs.ErrUnauthorised) {
			fmtNotice(x.e, fmt.Sprintf("org %s: re-anchoring failed: %s", r.name, describe(err)))
		}
	}
}

// ownAnchorPending reports whether a served log has an entry signed by a superseded identity of the own account
// with no entry signed by the current identity after it (the own anchor is missing). It only selects logs to
// re-anchor; AnchorOrg validates everything.
func (x *device) ownAnchorPending(ctx context.Context, id logs.LogID) bool {
	raw, err := x.conn.GetLog(ctx, id, 0)
	if err != nil {
		return false
	}
	entries, err := decodeEntries(raw)
	if err != nil {
		return false
	}
	l := x.d.Log()
	cur := l.Epoch()
	old := map[crypto.Kid]bool{}
	for _, ep := range l.Epochs() {
		if ep.Epoch < cur.Epoch {
			old[ep.Identity.Kid()] = true
		}
	}
	pending := false
	for _, en := range entries {
		for _, s := range en.Sigs {
			if old[s.Kid] {
				pending = true
			}
			if s.Kid == cur.Identity.Kid() {
				pending = false
			}
		}
	}
	return pending
}

// refreshShared syncs the vaults shared with the account (05 §8). A vault that fails validation is reported and
// skipped, so that one shared vault cannot stop the use of the others; its error is shown on every run.
func (x *device) refreshShared(ctx context.Context) error {
	ids, err := x.sharedVaults(ctx)
	if err != nil {
		return err
	}
	x.shared = nil
	for _, v := range ids {
		granted, err := x.syncShared(ctx, v)
		if err != nil {
			fmtNotice(x.e, fmt.Sprintf("shared vault %s: %s", shortID(v), describe(err)))
			continue
		}
		if granted {
			x.shared = append(x.shared, v)
		}
	}
	return nil
}

// gossip runs the head cross-check between own devices (07 §7): fetch and compare, then upload at most hourly.
// Only confirmed devices take part.
func (x *device) gossip(ctx context.Context) error {
	if x.d.Status() != account.StatusConfirmed {
		return nil
	}
	if err := x.eng.CheckGossip(ctx, x.d.AK(), x.d.AKEpoch()); err != nil {
		return err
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
// of the device keys (random nonces), so two encodings never compare equal.
func (x *device) save() error {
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

// waitFor polls fn every interval until it reports done, the timeout passes or ctx ends.
func waitFor(ctx context.Context, e *env, timeout time.Duration, fn func() (bool, error)) error {
	deadline := e.now().Add(timeout)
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
		if err := e.sleep(ctx, 2*time.Second); err != nil {
			return err
		}
	}
}

// anchorVault re-anchors a vault whose log or heads wait for an anchor of the own account (AN-1), found by a sync
// after the account rotated. Only a writable device writes; others report the pending anchor.
func (x *device) anchorVault(ctx context.Context, vault logs.ID) error {
	if err := x.writable(); err != nil {
		return fmt.Errorf("%w (another device must re-anchor it)", logs.ErrAnchorPending)
	}
	return x.reanchorVault(ctx, vault)
}

// emptyHead writes a head without item changes by the current identity (HD-8), which anchors the heads written
// with a superseded identity (AN-1). A vault without heads needs none.
func (x *device) emptyHead(ctx context.Context, vault logs.ID) error {
	if _, ok := x.eng.VaultState(vault).Head(); !ok {
		return nil
	}
	step, err := x.eng.NextHead(vault, x.d.Identity(), nil)
	if err != nil {
		return err
	}
	_, err = x.eng.WriteHead(ctx, vault, step, nil)
	return err
}

// reanchor runs AN-2 right after this device rotated the account: an empty head in the personal vault and an
// anchor plus empty head in every secrets vault.
func (x *device) reanchor(ctx context.Context) error {
	if err := x.emptyHead(ctx, x.personal()); err != nil {
		return err
	}
	dir, err := x.directory()
	if err != nil {
		return err
	}
	for _, v := range dir {
		if err := x.reanchorVault(ctx, v.id); err != nil {
			return fmt.Errorf("vault %s: %w", v.name, err)
		}
	}
	for _, v := range x.shared {
		if err := x.reanchorVault(ctx, v); err != nil {
			return fmt.Errorf("vault %s: %w", x.vaultName(v), err)
		}
	}
	orgs, err := x.records(orgTag)
	if err != nil {
		return err
	}
	for _, r := range orgs {
		org, ok := idField(r, orgLabel)
		if !ok {
			continue
		}
		// An org log with own entries signed by the superseded identity waits for this anchor (AN-1); a member
		// that is no admin cannot anchor and is skipped (AnchorOrg validates the signer, SR-4), as is an org that
		// the server no longer serves to the account (removed from it, RV-3).
		err := x.eng.AnchorOrg(ctx, x.d, org)
		if errors.Is(err, logs.ErrUnauthorised) || orgRefused(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("org %s: %w", r.name, err)
		}
	}
	return nil
}

// reanchorVault re-anchors one vault after the own rotation (03 AN-2, 05 §6 step 5): in a vault the account
// administers a vault rotation by the new identity (new TK, envelopes to every other principal; it anchors the log),
// then an empty head (HD-8); in a vault where the account only writes, the empty head. core/sync checks before the
// rotation that no entry or head signed with a superseded identity appeared after the positions validated before
// the rotation (logs.ErrStaleIdentity, OI-37): such objects may be forgeries by the removed authority.
func (x *device) reanchorVault(ctx context.Context, vault logs.ID) error {
	err := x.eng.RotateVault(ctx, x.d, vault)
	if errors.Is(err, logs.ErrUnauthorised) {
		err = nil // not an admin: the log needs no anchor from this account
	}
	if err != nil {
		return staleErr(vault, err)
	}
	if err := x.syncSecretsVault(ctx, vault); err != nil && !errors.Is(err, logs.ErrAnchorPending) {
		return err
	}
	return x.emptyHead(ctx, vault)
}

// staleErr explains logs.ErrStaleIdentity from a re-anchoring; other errors pass unchanged.
func staleErr(vault logs.ID, err error) error {
	if !errors.Is(err, logs.ErrStaleIdentity) {
		return err
	}
	return fmt.Errorf("vault %s: objects signed with the superseded identity appeared after the position validated "+
		"before the rotation; the vault is not re-anchored (possible forgery by the removed authority, 03 AN-2): %w",
		shortID(vault), err)
}
