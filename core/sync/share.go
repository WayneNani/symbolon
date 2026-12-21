package sync

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

// Sharing vaults between accounts (05 §8, §9, 03 §5): vault creation, grants with signcrypted TK envelopes (also to
// the members of a group, expanded here, OL-3), revocation with rotation, re-anchoring rotations (AN-2) and the keys
// of shared vaults (TK-2, VL-6). Every new entry is validated on a scratch copy of the log before it is uploaded.

// newTK returns a fresh vault key.
func newTK() crypto.Secret {
	tk := make(crypto.Secret, crypto.KeySize)
	_, _ = rand.Read(tk) // crypto/rand.Read never returns an error (Go ≥ 1.24)
	return tk
}

// writerOf returns the identity keys of a device that may write (07 UC-2, 03 FR-4): an unconfirmed device writes
// nothing (logs.ErrUnconfirmed), nor does a device whose account log forked (logs.ErrFork) or that has not adopted
// the current AK (account.ErrAKOutdated, 05 §6 step 7; its identity is superseded too). The frontends check the same
// before they offer a write; the engine does not rely on it.
func writerOf(d *account.Device) (*crypto.AuthorityKeys, error) {
	if err := writable(d); err != nil {
		return nil, err
	}
	if !d.AKCurrent() {
		return nil, account.ErrAKOutdated
	}
	return identityOf(d)
}

// writable checks UC-2 and FR-4 for a device (see writerOf).
func writable(d *account.Device) error {
	if d.Forked() {
		return logs.ErrFork
	}
	if d.Status() != account.StatusConfirmed {
		return logs.ErrUnconfirmed
	}
	return nil
}

// mayWrite checks UC-2 and FR-4 for the engine's own device before an upload that carries no device (heads,
// attachments, vault-log entries). A replica that is not an account.Device (a machine or a verifier) holds no write
// right in any vault (MK-3) and is refused (ErrInvalid).
func (e *Engine) mayWrite() error {
	d, isDevice := e.cfg.Account.(*account.Device)
	if !isDevice {
		return ErrInvalid
	}
	return writable(d)
}

// identityOf returns the device's current identity keys (ID-K1); without them it cannot sign (ErrNoKey).
func identityOf(d *account.Device) (*crypto.AuthorityKeys, error) {
	id := d.Identity()
	if id == nil {
		return nil, ErrNoKey
	}
	return id, nil
}

// CreateVault creates a vault of kind shared or secrets (VL-1): owned by the own account, or by a pinned org in
// which the own account is owner or admin (org_ref at the org log's head, VL-7). The genesis carries tk_commit of a
// fresh TK, which goes into the account's keyring (TK-2) and the engine's keys. It returns the vault id.
func (e *Engine) CreateVault(ctx context.Context, d *account.Device, kind logs.VaultKind, org *ID) (ID, error) {
	vault := logs.NewID()
	err := e.run(ctx, func(w *ClientState) error {
		identity, err := writerOf(d)
		if err != nil {
			return err
		}
		tk := newTK()
		body := logs.VaultGenesisBody{Vault: vault, Kind: kind, TKCommit: logs.TKCommit(vault, 0, tk)}
		var orgRef *LogRef
		if org == nil {
			ref := e.cfg.Account.Log().Ref()
			body.Owner.Account = &ref
		} else {
			o, err := e.syncOrg(ctx, w, *org)
			if err != nil {
				return err
			}
			if err := e.policyAllows(*org, o.Policy()); err != nil {
				return err // 13 PO-4…PO-6
			}
			ref, head := o.Ref(), o.Head()
			body.Owner.Org, orgRef = &ref, &head
		}
		scratch := logs.NewVaultLog(vault, resolver{e})
		g := e.nextEntry(scratch, logs.TypeGenesis, body, orgRef, identity)
		if err := scratch.Append(g); err != nil {
			return err
		}
		wrap := must(d.KeyringWrap(scratch, 0, tk)) // writerOf checked the device; the TK matches the genesis
		// The keyring wrap first: a wrap whose genesis never arrives is orphaned and harmless (TK-1), a genesis
		// without the wrap would lose the TK.
		if err := e.putKeyring(ctx, wrap); err != nil {
			return err
		}
		if err := e.cfg.Transport.CreateVault(ctx, vault); err != nil {
			return err
		}
		if err := e.appendAll(ctx, []*logs.Entry{g}); err != nil {
			return err
		}
		e.keys.put(vault, 0, tk)
		return e.syncVaultLog(ctx, w, vault, e.vault(vault))
	})
	return vault, err
}

// putKeyring stores a keyring wrap of the own account (TK-2).
func (e *Engine) putKeyring(ctx context.Context, b account.Blob) error {
	_, err := e.cfg.Transport.PutEnvelope(ctx, Envelope{ID: logs.NewID(), Recipient: WrapRecipient(account.BlobKeyring),
		Payload: b.Bytes})
	return err
}

// Share is one account to grant: its role and the groups whose expansion produced the grant (OL-3, informational).
type Share struct {
	Account ID
	Role    logs.Role
	Via     []ID
	Until   uint64 // temporary grant: the time from which it is expired (15 TG-1); 0 for a permanent grant
	Request *Hash  // the access request the grant answers (15 AR-4), or nil
}

// Grant grants a vault to accounts (05 §8, VL-3), in one operation: each account becomes a contact (tofu if it was
// not pinned, PN-1; a key change is crypto.ErrKeyChanged and blocks the grant until AcceptKeyChange), and gets a
// grant with role, its current identity bundle and an envelope SC(own identity → that bundle, ctx tk, {first: 0,
// tks: every epoch}). For org-owned vaults the account must be an org member and OL-4 must hold. The server-side
// membership is set first (it lets the recipient read the vault and its envelope), then the entries are appended and
// the envelopes delivered. The vault's keys are loaded first (LoadVaultKeys); a missing TK of any epoch is ErrNoKey.
func (e *Engine) Grant(ctx context.Context, d *account.Device, vault ID, shares []Share) error {
	return e.run(ctx, func(w *ClientState) error { return e.grantContacts(ctx, w, d, vault, shares) })
}

// grantContacts makes every account of shares a contact (tofu unless pinned already, PN-1) and grants (see Grant).
func (e *Engine) grantContacts(ctx context.Context, w *ClientState, d *account.Device, vault ID, shares []Share) error {
	for _, s := range shares {
		if _, err := e.contact(w, s.Account); err != nil {
			return err
		}
	}
	return e.grant(ctx, w, d, vault, shares)
}

// GrantGroup grants a vault to every member of a group of a pinned org who is not a principal yet (05 §8 "to a
// group", OL-3), each grant with via = [group]. OL-4 must hold for the group: the org's owner, the accounts that set
// the group and those that added each member are accepted pins (tofu or verified, PN-4); accounts the client only
// saw while validating signatures do not count (logs.ErrUnauthorised, M2). It returns the accounts granted.
func (e *Engine) GrantGroup(ctx context.Context, d *account.Device, vault, org, group ID, role logs.Role) ([]ID, error) {
	var granted []ID
	err := e.run(ctx, func(w *ClientState) error {
		o, err := e.syncOrg(ctx, w, org)
		if err != nil {
			return err
		}
		if err := o.GroupAnchored(group, e.pinnedBy(w)); err != nil {
			return err
		}
		if err := e.syncVaultLog(ctx, w, vault, e.vault(vault)); err != nil {
			return err
		}
		g, _ := o.Group(group)
		var shares []Share
		for _, m := range g.Members {
			if m == e.ownAccount() {
				continue
			}
			if r, _ := e.vault(vault).log.RoleAt(m, e.vault(vault).log.Head()); r != logs.RoleNone {
				continue
			}
			shares = append(shares, Share{Account: m, Role: role, Via: []ID{group}})
			granted = append(granted, m)
		}
		return e.grant(ctx, w, d, vault, shares)
	})
	return granted, err
}

// pinnedBy returns the OL-4 predicate: the own account and accepted pins.
func (e *Engine) pinnedBy(w *ClientState) func(ID) bool {
	own := e.ownAccount()
	return func(id ID) bool {
		if id == own {
			return true
		}
		p, _ := lookup(w.Peers, id[:], pinKey)
		return accepted(p)
	}
}

// vaultOrg returns the org log of an org-owned vault and org_ref for new entries (its usable head, VL-7), or nil.
// The org log was synced in this operation when the vault's keys were loaded (loadVaultKeys checks the org's policy).
func (e *Engine) vaultOrg(v *logs.VaultLog) (*logs.OrgLog, *LogRef) {
	ref := v.Owner().Org
	if ref == nil {
		return nil, nil
	}
	o, _ := e.org(*ref) // synced by vaultPolicy in loadVaultKeys
	head := o.Head()
	return o, &head
}

// grant appends the grants of shares (see Grant).
func (e *Engine) grant(ctx context.Context, w *ClientState, d *account.Device, vault ID, shares []Share) error {
	if len(shares) == 0 {
		return nil
	}
	if _, err := writerOf(d); err != nil {
		return err
	}
	if err := e.loadVaultKeys(ctx, w, d, vault); err != nil {
		return err
	}
	return e.grantLoaded(ctx, w, d, vault, shares)
}

// grantLoaded appends the grants of shares to a vault whose log and keys were loaded in this operation.
func (e *Engine) grantLoaded(ctx context.Context, w *ClientState, d *account.Device, vault ID, shares []Share) error {
	identity, _ := identityOf(d) // checked by the caller
	v := e.vault(vault)
	if err := noMachines(v.log); err != nil {
		return err
	}
	o, orgRef := e.vaultOrg(v.log)
	epoch := v.log.Epoch()
	tks, err := e.allTKs(vault, epoch)
	if err != nil {
		return err
	}
	scratch, _ := logs.ReplayVault(vault, resolver{e}, v.log.Entries()) // entries were validated before
	var entries []*logs.Entry
	var fs []Followup
	for _, s := range shares {
		if err := anchored(o, s.Account, e.pinnedBy(w)); err != nil {
			return err
		}
		peer, err := e.peer(s.Account)
		if err != nil {
			return err
		}
		if err := e.logged(s.Account, peer); err != nil {
			return err
		}
		bundle := peer.Epoch().Identity
		env := must(crypto.SCSeal(identity, bundle, logs.TKContextBytes(vault, epoch, s.Account),
			must(cbor.Marshal(logs.TKPayload{First: 0, TKs: tks}))))
		ref := peer.Ref()
		en := e.nextEntry(scratch, logs.TypeGrant, logs.GrantBody{Principal: logs.Principal{Account: &ref},
			Bundle: logs.KeyOf(bundle), Role: s.Role, Epoch: epoch, Envelope: logs.HashOf(env), Via: s.Via, Until: s.Until,
			Request: s.Request}, orgRef, identity)
		if err := scratch.Append(en); err != nil {
			return err
		}
		entries = append(entries, en)
		fs = append(fs, Followup{Log: vaultLog(vault), Entry: en.Ref(), Kind: FollowEnvelope, Target: s.Account,
			Payload: env})
	}
	for _, s := range shares {
		if err := e.cfg.Transport.SetVaultMember(ctx, vault, s.Account, string(s.Role)); err != nil {
			return err
		}
	}
	return e.upload(ctx, w, vault, entries, fs)
}

// upload stages the follow-ups of vault-log entries (SH-9), appends the entries, performs the follow-ups and syncs
// the vault log.
func (e *Engine) upload(ctx context.Context, w *ClientState, vault ID, entries []*logs.Entry, fs []Followup) error {
	if err := e.stage(fs); err != nil {
		return err
	}
	if err := e.appendAll(ctx, entries); err != nil {
		return err
	}
	if err := e.complete(ctx, fs); err != nil {
		return err
	}
	return e.syncVaultLog(ctx, w, vault, e.vault(vault))
}

// noMachines refuses to grant accounts a vault that an active machine reads (05 MA-6, ErrMachines): the machine
// reads only its owner's account log and could not validate the vault any more.
func noMachines(v *logs.VaultLog) error {
	for _, p := range v.Principals() {
		if p.Principal.Machine != nil {
			return ErrMachines
		}
	}
	return nil
}

// replayedOrgRef returns org_ref for new entries of an org-owned vault whose log was replayed in this operation
// (the replay synced the org log, VL-1), or nil for an account-owned vault.
func (e *Engine) replayedOrgRef(v *logs.VaultLog) *LogRef {
	ref := v.Owner().Org
	if ref == nil {
		return nil
	}
	head := e.orgs[ref.Org].Head()
	return &head
}

// anchored checks OL-4 for a principal of an org-owned vault (no check for account-owned vaults).
func anchored(o *logs.OrgLog, account ID, pinned func(ID) bool) error {
	if o == nil {
		return nil
	}
	return o.Anchored(account, pinned)
}

// allTKs returns the TKs of the epochs 0 … epoch held by the engine (TK-3: a grant carries every epoch).
func (e *Engine) allTKs(vault ID, epoch uint64) ([][]byte, error) {
	out := make([][]byte, 0, epoch+1)
	for ep := uint64(0); ep <= epoch; ep++ {
		tk, err := e.keys.TK(items.ID(vault), ep)
		if err != nil {
			return nil, err
		}
		out = append(out, tk)
	}
	return out, nil
}

// Revoke removes principals (accounts or machines) from a vault (05 §9): one revoke per principal and, in the same
// operation, a rotate to a fresh TK (VL-4, VL-5, VL-8) whose envelopes go to every remaining principal except the
// own account, sealed to its current identity (machines: the bundle of their grant). The new TK goes into the own
// keyring (TK-2); the server-side membership of removed accounts is dropped last. It returns the items the removed
// principals could read: the accepted items of the vault, which should be changed (05 §9 step 3, G7 covers only new
// data). Before rotating, the vault log is checked as for RotateVault (AN-2).
func (e *Engine) Revoke(ctx context.Context, d *account.Device, vault ID, principals []ID) ([]items.ID, error) {
	var out []items.ID
	err := e.run(ctx, func(w *ClientState) error {
		if len(principals) == 0 {
			return ErrInvalid
		}
		if err := e.rotate(ctx, w, d, vault, principals); err != nil {
			return err
		}
		for _, t := range e.vault(vault).state.Triples() {
			out = append(out, t.Item)
		}
		return nil
	})
	return out, err
}

// RotateVault rotates a vault the own account administers without removing anyone: the re-anchoring of 05 §6 step 5
// (AN-2) after the own account rotated, a scheduled rotation, or the completion of an interrupted revoke. The served
// vault log is checked against the high-water mark validated before (rollback, fork) and must not contain entries
// signed with a superseded identity of the own account after it (logs.ErrStaleIdentity: possible forgeries by a
// removed authority are shown, not anchored).
func (e *Engine) RotateVault(ctx context.Context, d *account.Device, vault ID) error {
	return e.run(ctx, func(w *ClientState) error { return e.rotate(ctx, w, d, vault, nil) })
}

// rotate appends revoke entries for principals and a rotate (see Revoke and RotateVault).
func (e *Engine) rotate(ctx context.Context, w *ClientState, d *account.Device, vault ID, principals []ID) error {
	identity, err := writerOf(d)
	if err != nil {
		return err
	}
	scratch, err := e.servedVault(ctx, w, vault)
	if err != nil {
		return err
	}
	orgRef := e.replayedOrgRef(scratch)
	var entries []*logs.Entry
	var removed []Followup
	for _, p := range principals {
		en := e.nextEntry(scratch, logs.TypeRevoke, logs.RevokeBody{Principal: p}, orgRef, identity)
		if err := scratch.Append(en); err != nil {
			return err
		}
		entries = append(entries, en)
		if pr, _ := scratch.Principal(p); pr.Principal.Account != nil {
			removed = append(removed, Followup{Log: vaultLog(vault), Entry: en.Ref(), Kind: FollowVaultMember, Target: p})
		}
	}
	tk, epoch := newTK(), scratch.LastEpoch()+1
	refs, fs, err := e.rotateEnvelopes(scratch, identity, vault, epoch, tk)
	if err != nil {
		return err
	}
	rot := e.nextEntry(scratch, logs.TypeRotate, logs.VaultRotateBody{Epoch: epoch, TKCommit: logs.TKCommit(vault, epoch, tk),
		Envelopes: refs}, orgRef, identity)
	if err := scratch.Append(rot); err != nil {
		return err
	}
	for i := range fs {
		fs[i].Entry = rot.Ref()
	}
	wrap := must(d.KeyringWrap(scratch, epoch, tk)) // writerOf checked the device; the TK matches the rotate
	// The keyring wrap first (see CreateVault), then the entries, then the envelopes, then the mirror memberships of
	// removed accounts are dropped (RV-1).
	if err := e.putKeyring(ctx, wrap); err != nil {
		return err
	}
	if err := e.upload(ctx, w, vault, append(entries, rot), append(fs, removed...)); err != nil {
		return err
	}
	e.keys.put(vault, epoch, tk)
	return nil
}

// servedVault fetches a vault log from its genesis and replays it for an entry that may follow objects waiting for an
// anchor (RotateVault, ReleaseVault): no entry signed with a superseded identity of the own account after the
// high-water mark and no such head after the head mark (AN-2, logs.ErrStaleIdentity), every served entry valid (a
// pending anchor is the log's own state) and the mark contained (rollback, fork).
func (e *Engine) servedVault(ctx context.Context, w *ClientState, vault ID) (*logs.VaultLog, error) {
	hwm, _ := lookup(w.Logs.Vaults, vault[:], hwmKey)
	served, err := e.fetchLog(ctx, vaultLog(vault), 0)
	if err != nil {
		return nil, err
	}
	if err := logs.StaleSince(served, hwm.HWM.Seq, e.superseded()...); err != nil {
		return nil, err
	}
	if err := e.staleHeads(ctx, w, vault); err != nil {
		return nil, err
	}
	scratch, err := logs.ReplayVault(vault, resolver{e}, served)
	if err := anchorPendingOnly(scratch, served, err); err != nil {
		return nil, err
	}
	if err := contains(scratch, hwm.HWM); err != nil {
		return nil, err
	}
	return scratch, nil
}

// StaleHeads applies the head-chain check of AN-2 (staleHeads) against the persisted state before a re-anchoring
// writes an empty head without a vault rotation (05 §6 step 5: the personal vault, a vault where the account only
// writes): logs.ErrStaleIdentity when a head of a superseded identity of the own account follows the position
// validated before the rotation. It changes nothing.
func (e *Engine) StaleHeads(ctx context.Context, vault ID) error {
	return e.staleHeads(ctx, e.st, vault)
}

// staleHeads applies AN-2 to the head chain: a head after the persisted head mark (or after a later head mark of the
// device's own fork resolution, 05 §5) whose author is the own account at an account-log position of a superseded
// epoch may be a forgery by the removed authority (logs.ErrStaleIdentity). A vault without either is not checked.
func (e *Engine) staleHeads(ctx context.Context, w *ClientState, vault ID) error {
	hs, ok := lookup(w.Heads, vault[:], headKey)
	if mark, _, has := headMark(w, vault); has {
		hs.Seq, ok = max(hs.Seq, mark.Seq), true
	}
	if !ok {
		return nil
	}
	raw, err := e.cfg.Transport.GetHeads(ctx, vault, hs.Seq+1)
	if err != nil {
		return err
	}
	recs, err := decodeRecords(raw)
	if err != nil {
		return err
	}
	l := e.cfg.Account.Log()
	cur := l.Epoch().Epoch
	for _, r := range recs {
		sh, err := items.DecodeSignedHead(r.Head)
		if err != nil {
			return classify(err)
		}
		a := sh.Head.Author
		if ID(a.Account) != l.Account() {
			continue
		}
		if l.EpochAt(a.Ref.Seq).Epoch < cur {
			return fmt.Errorf("%w: head %d (AN-2)", logs.ErrStaleIdentity, sh.Head.Seq)
		}
	}
	return nil
}

// rotateEnvelopes seals the new TK to every principal active after the last entry of scratch except the own
// account (VL-5, sorted by principal id): accounts at their current identity (after the key gate, TL-8), machines at
// their grant's bundle.
func (e *Engine) rotateEnvelopes(scratch *logs.VaultLog, identity *crypto.AuthorityKeys, vault ID, epoch uint64,
	tk crypto.Secret) ([]logs.EnvelopeRef, []Followup, error) {
	refs := []logs.EnvelopeRef{}
	var out []Followup
	payload := must(cbor.Marshal(logs.TKPayload{First: epoch, TKs: [][]byte{tk}}))
	for _, p := range scratch.Active() {
		if p.ID == e.ownAccount() {
			continue
		}
		bundle := p.Bundle
		if p.Principal.Account != nil {
			peer, _ := e.peer(p.ID) // resolved by the replay of its grant in this operation (VL-3)
			if err := e.logged(p.ID, peer); err != nil {
				return nil, nil, err
			}
			bundle = peer.Epoch().Identity
		}
		env := must(crypto.SCSeal(identity, bundle, logs.TKContextBytes(vault, epoch, p.ID), payload))
		refs = append(refs, logs.EnvelopeRef{Principal: p.ID, Envelope: logs.HashOf(env)})
		kind := FollowEnvelope
		if p.Principal.Machine != nil {
			kind = FollowMachineEnvelope
		}
		out = append(out, Followup{Log: vaultLog(vault), Kind: kind, Target: p.ID, Payload: env})
	}
	return refs, out, nil
}

// LoadVaultKeys syncs a vault log and loads every key of the vault the own account can open (TK-2, VL-6): TKs from
// the own keyring (vaults it created or rotated as admin; older AK epochs through the ak-prev chain) and TKs from the
// envelopes addressed to it that a grant or rotate of the validated log references by hash. Envelopes the server
// serves under other entries, or not at all, are skipped (the epochs stay without a key: ErrNoKey on read). An
// envelope that matches its reference but does not open (logs.ErrEnvelope) or carries a TK that fails tk_commit
// (logs.ErrTKCommit, H4) stops the operation. Envelopes sealed before the own account rotated open with the identity
// of their epoch (account.Device.IdentityOf). It returns the number of epochs with a key.
func (e *Engine) LoadVaultKeys(ctx context.Context, d *account.Device, vault ID) (int, error) {
	n := 0
	err := e.run(ctx, func(w *ClientState) error {
		if err := e.loadVaultKeys(ctx, w, d, vault); err != nil {
			return err
		}
		n = e.keys.count(vault)
		return nil
	})
	return n, err
}

func (e *Engine) loadVaultKeys(ctx context.Context, w *ClientState, d *account.Device, vault ID) error {
	v := e.vault(vault)
	if err := e.syncVaultLog(ctx, w, vault, v); err != nil {
		return err
	}
	if _, err := e.vaultPolicy(v.log); err != nil {
		return err // 13 PO-4…PO-6: the org's policy excludes this client or device
	}
	if err := e.grantAllows(vault, v.log); err != nil {
		return err // 15 TG-5: the own temporary grant has expired
	}
	if err := e.LoadAKChain(ctx, d); err != nil {
		return err
	}
	wraps, err := e.cfg.Transport.GetEnvelopes(ctx, WrapRecipient(account.BlobKeyring), 0)
	if err != nil {
		return err
	}
	for ep := uint64(0); ep <= v.log.Epoch(); ep++ {
		e.openKeyring(d, v.log, ep, wraps)
	}
	return e.openEnvelopes(ctx, d, vault, v.log)
}

// openEnvelopes opens the TK envelopes of the own account referenced by the vault log.
func (e *Engine) openEnvelopes(ctx context.Context, d *account.Device, vault ID, v *logs.VaultLog) error {
	envs, err := e.cfg.Transport.GetVaultEnvelopes(ctx, vault, 0)
	if err != nil {
		return err
	}
	byHash := map[Hash][]byte{}
	for _, env := range envs {
		byHash[logs.HashOf(env.Payload)] = env.Payload
	}
	ids := &identities{e: e, d: d, ctx: ctx}
	own := e.ownAccount()
	for seq := uint64(0); seq < v.Len(); seq++ {
		ref, ok := v.EnvelopeFor(seq, own)
		if !ok {
			continue
		}
		env, ok := byHash[ref]
		if !ok {
			continue
		}
		en, _ := v.Entry(seq)
		if err := e.openTK(ids, v, own, en.Hash(), env); err != nil {
			return err
		}
	}
	return nil
}

// openTK opens one TK envelope with the identities of the own account, newest first.
func (e *Engine) openTK(ids *identities, v *logs.VaultLog, own ID, entry Hash, env []byte) error {
	var last error
	for i := 0; ; i++ {
		id, err := ids.get(i)
		if err != nil {
			return errors.Join(last, err)
		}
		last = e.keys.AddEnvelope(v, id, own, entry, env)
		if !errors.Is(last, logs.ErrEnvelope) {
			return last
		}
	}
}

// identities yields the own account's identities, the current one first and older ones loaded from their wraps
// when needed.
type identities struct {
	e    *Engine
	d    *account.Device
	ctx  context.Context
	list []*crypto.AuthorityKeys
	done bool
}

// errNoIdentity ends the list of identities.
var errNoIdentity = errors.New("sync: no further identity")

// get returns the i-th identity (0: current, then the epochs before it, newest first) or errNoIdentity.
func (s *identities) get(i int) (*crypto.AuthorityKeys, error) {
	if err := s.load(); err != nil {
		return nil, err
	}
	if i >= len(s.list) {
		return nil, errNoIdentity
	}
	return s.list[i], nil
}

// load fills the list once: the current identity and every older one whose wrap opens under an AK the device holds.
func (s *identities) load() error {
	if s.done {
		return nil
	}
	s.done = true
	id, err := identityOf(s.d)
	if err != nil {
		return err
	}
	s.list = []*crypto.AuthorityKeys{id}
	cur := s.d.Log().Epoch().Epoch
	if cur == 0 {
		return nil
	}
	envs, err := s.e.cfg.Transport.GetEnvelopes(s.ctx, WrapRecipient(account.BlobIdentity), 0)
	if err != nil {
		return err
	}
	for ep := cur; ep > 0; ep-- {
		for _, env := range envs {
			if id, err := s.d.IdentityOf(ep-1, env.Payload); err == nil {
				s.list = append(s.list, id)
				break
			}
		}
	}
	return nil
}

// count returns the number of epochs with a key for a vault.
func (k *Keyring) count(vault ID) int { return len(k.keys[vault]) }
