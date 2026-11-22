package main

import (
	"bytes"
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
	notices []sync.Notice
	saved   []byte // the Saved encoding last written
}

// clock returns the env clock in seconds.
func (e *env) clock() uint64 { return uint64(e.now().Unix()) }

// openDevice opens the device of this directory: it signs in, fetches and validates the account log, checks it
// against the persisted high-water mark (FR-2, CS-10: a log that does not contain it is a rollback or fork, before
// anything is restored), restores the device (account.Restore), opens the engine and refreshes every vault.
func openDevice(ctx context.Context, e *env) (*device, error) {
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
	k := kek(ps, f.KEKSalt)
	saved, err := account.DecodeSaved(f.Saved)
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
	l, err := fetchAccountLog(ctx, conn, f.Account)
	if err != nil {
		return nil, err
	}
	sk, err := sync.OpenStateKey(k, saved.Authority, f.StateKey)
	if err != nil {
		return nil, fmt.Errorf("%w: state key", account.ErrSaved)
	}
	if err := checkMark(h, sk, saved.Authority, l); err != nil {
		return nil, err
	}
	j, err := loadJournal(h)
	if err != nil {
		return nil, err
	}
	d, applied, err := restoreWithJournal(l, saved, j, options(k, f.Name, e.clock))
	if err != nil {
		return nil, explainRestore(err, l, saved)
	}
	x := &device{e: e, h: h, f: f, kek: k, d: d, conn: conn, saved: f.Saved}
	if err := x.openEngine(sk); err != nil {
		return nil, err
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

// checkMark compares a freshly validated account log with the high-water mark of the persisted client state.
func checkMark(h *home, sk crypto.Secret, holder logs.ID, l *logs.AccountLog) error {
	raw, err := h.syncStore().Load(sync.StateFile)
	if errors.Is(err, sync.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	st, err := sync.OpenState(sk, holder, raw)
	if err != nil {
		return err
	}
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

// refresh syncs the account log, adopts a rotation by another device, loads identity and keys, and syncs the
// personal vault and every secrets vault of the directory (SY-4: log, keys, heads).
func (x *device) refresh(ctx context.Context) error {
	n, err := x.eng.SyncAccount(ctx)
	if err != nil {
		return err
	}
	x.notices = n
	if err := x.adopt(ctx); err != nil {
		return err
	}
	if err := x.eng.LoadIdentity(ctx, x.d); err != nil {
		return err
	}
	if err := x.loadAKChain(ctx); err != nil {
		return err
	}
	if _, err := x.eng.LoadKeyring(ctx, x.d); err != nil {
		return err
	}
	if err := x.completeRotation(ctx); err != nil {
		return err
	}
	if _, err := x.eng.SyncVault(ctx, x.personal()); err != nil {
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
		if err != nil {
			return fmt.Errorf("vault %s: %w", v.name, err)
		}
	}
	if err := x.gossip(ctx); err != nil {
		return err
	}
	return x.save()
}

// adopt installs the AK of a rotation another device appended (05 §6, AK-3).
func (x *device) adopt(ctx context.Context) error {
	if x.d.AKEpoch() == x.d.Log().Epoch().Epoch {
		return nil
	}
	kid := x.d.Kid()
	raw, err := x.conn.GetEnvelopes(ctx, kid[:], 0)
	if err != nil {
		return err
	}
	envs := account.Envelopes{}
	for _, env := range raw {
		if env.LogSeq == nil {
			continue
		}
		en, ok := x.d.Log().Entry(*env.LogSeq)
		if !ok {
			continue
		}
		envs[account.EnvelopeKey{Entry: en.Hash(), Recipient: kid}] = env.Payload
	}
	_, err = x.d.AdoptRotation(envs)
	return err
}

// loadAKChain loads the older AKs through the ak-prev chain (AK-4), so that keyring wraps written under older
// epochs (secrets vaults) still open. A missing or wrong wrap stops the walk; the AKs found so far are kept and a
// vault whose key stays unavailable fails when it is synced.
func (x *device) loadAKChain(ctx context.Context) error {
	if x.d.AKEpoch() == 0 {
		return nil
	}
	envs, err := x.conn.GetEnvelopes(ctx, sync.WrapRecipient(account.BlobAKPrev), 0)
	if err != nil {
		return err
	}
	wraps := make([][]byte, 0, len(envs))
	for _, env := range envs {
		wraps = append(wraps, env.Payload)
	}
	_, _ = x.d.LoadAKChain(wraps)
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

// save writes the device record if the saved device state changed.
func (x *device) save() error {
	b := x.d.Saved().Encode()
	if bytes.Equal(b, x.saved) {
		return nil
	}
	x.f.Saved = b
	if err := x.h.saveDevice(x.f); err != nil {
		return err
	}
	x.saved = b
	return nil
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

// anchorVault re-anchors a secrets vault after an account rotation (03 AN-2): an anchor entry in the vault log and
// an empty head (HD-8), both by the account's current identity, so that the log entries and heads signed with the
// superseded identity become usable for every verifier (AN-1). Only a confirmed device writes; others report the
// pending anchor.
func (x *device) anchorVault(ctx context.Context, vault logs.ID) error {
	if err := x.writable(); err != nil {
		return fmt.Errorf("%w (another device must re-anchor it)", logs.ErrAnchorPending)
	}
	// The engine keeps no copy of a log that failed to sync: replay the served log here. Entries signed with the
	// superseded identity are applied tentatively (AN-1), so the copy reaches the end of the served log.
	raw, err := x.conn.GetLog(ctx, logs.LogID{Kind: logs.KindVault, ID: vault}, 0)
	if err != nil {
		return err
	}
	entries, err := decodeEntries(raw)
	if err != nil {
		return err
	}
	res := logs.NewDirectory()
	if err := res.AddAccount(x.d.Log()); err != nil {
		return err
	}
	vl, err := logs.ReplayVault(vault, res, entries)
	if err != nil && !errors.Is(err, logs.ErrAnchorPending) {
		return err
	}
	if vl.Len() == 0 {
		return logs.ErrAnchorPending
	}
	last, _ := vl.Entry(vl.Len() - 1)
	prev := last.Hash()
	en, err := logs.NewEntry(logs.Draft{Log: logs.LogID{Kind: logs.KindVault, ID: vault}, Seq: vl.Len(), Prev: &prev,
		Time: x.e.clock(), Type: logs.TypeAnchor, Body: logs.AnchorBody{}, Signers: []logs.Signer{x.signer()}})
	if err != nil {
		return err
	}
	if err := x.eng.AppendVault(ctx, vault, []*logs.Entry{en.Sign(x.d.Identity())}); err != nil {
		return err
	}
	if err := x.syncSecretsVault(ctx, vault); err != nil && !errors.Is(err, logs.ErrAnchorPending) {
		return err
	}
	return x.emptyHead(ctx, vault)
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
		if err := x.anchorVault(ctx, v.id); err != nil {
			return fmt.Errorf("vault %s: %w", v.name, err)
		}
	}
	return nil
}
