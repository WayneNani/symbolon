package sync

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

// Sharing vaults between accounts (05 §8, §9, 03 §5): vault creation, grants with signcrypted TK envelopes (also to
// the members of a group, expanded here, OL-3) and the keys of shared vaults (TK-2, VL-6); revocation and vault
// rotations are in rotation.go. Every new entry is validated on a scratch copy of the log before it is uploaded.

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

// mayWrite checks UC-2, FR-4 and 05 §6 step 7 (account.ErrAKOutdated: what a superseded identity signs at the new
// position of the account log is invalid for every reader) for the engine's own device before an upload that carries no
// device (heads, attachments, vault-log entries). A replica that is not an account.Device (a machine or a verifier)
// holds no write right in any vault (MK-3) and is refused (ErrInvalid).
func (e *Engine) mayWrite() error {
	d, isDevice := e.cfg.Account.(*account.Device)
	if !isDevice {
		return ErrInvalid
	}
	if err := writable(d); err != nil {
		return err
	}
	if !d.AKCurrent() {
		return account.ErrAKOutdated
	}
	return nil
}

// identityOf returns the device's current identity keys (ID-K1); without them it cannot sign (ErrNoKey).
func identityOf(d *account.Device) (*crypto.AuthorityKeys, error) {
	id := d.Identity()
	if id == nil {
		return nil, ErrNoKey
	}
	return id, nil
}

// signer returns the identity keys to sign an entry with that is prepared on a log which load fetches. Whether the
// device may write is checked before the fetch, and again after it: load may take in a rotation by another own device
// (recheck, 04 SY-8), whose identity signs then.
func signer(d *account.Device, load func() error) (*crypto.AuthorityKeys, error) {
	if _, err := writerOf(d); err != nil {
		return nil, err
	}
	if err := load(); err != nil {
		return nil, err
	}
	return writerOf(d)
}

// CurrentIdentity returns the identity keys of the account's current epoch. A device whose last sync took in the
// rotation of another own device, but broke off before the new identity, loads it first (LoadIdentity: account.ErrIdentity
// if no wrap opens).
func (e *Engine) CurrentIdentity(ctx context.Context, d *account.Device) (*crypto.AuthorityKeys, error) {
	if id := d.Identity(); id != nil {
		if id.Kid() == d.Log().Epoch().Identity.Kid() {
			return id, nil
		}
	}
	if err := e.LoadIdentity(ctx, d); err != nil {
		return nil, err
	}
	return d.Identity(), nil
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
		c := e.change(logs.NewVaultLog(vault, resolver{e}), orgRef, identity)
		c.add(logs.TypeGenesis, body)
		if c.err != nil {
			return c.err
		}
		wrap := must(d.KeyringWrap(c.log, 0, tk)) // writerOf checked the device; the TK matches the genesis
		// The keyring wrap first: a wrap whose genesis never arrives is orphaned and harmless (TK-1), a genesis
		// without the wrap would lose the TK.
		if err := e.putWrap(ctx, wrap); err != nil {
			return err
		}
		if err := e.cfg.Transport.CreateVault(ctx, vault); err != nil {
			return err
		}
		// A log of its own: nobody else appends to it, and there is nothing to follow up.
		return e.send(ctx, c.log, c.entries, nil, func() error {
			e.keys.put(vault, 0, tk)
			return e.synced(ctx, vault, c.entries, e.syncVaultLog(ctx, w, vault, e.vault(vault)))
		})
	})
	return vault, err
}

// putWrap stores a wrap of the own account under the tag of its kind (TK-2, AK-4, ID-K1).
func (e *Engine) putWrap(ctx context.Context, b account.Blob) error {
	return e.putOwn(ctx, Envelope{ID: logs.NewID(), Recipient: WrapRecipient(b.Kind), Payload: b.Bytes})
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
// saw while validating signatures do not count (logs.ErrUnauthorised, M2). shown are the members the user saw: a member who
// would be granted and is not among them is ErrStale, and nothing is granted; nil accepts the group as it is. It returns the
// accounts granted.
func (e *Engine) GrantGroup(ctx context.Context, d *account.Device, vault, org, group ID, role logs.Role, shown []ID) ([]ID, error) {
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
			if !slices.Contains(shown, m) {
				if shown != nil {
					return ErrStale
				}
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
	scratch, err := e.scratchVault(vault)
	if err != nil {
		return err
	}
	c := e.change(scratch, orgRef, identity)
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
		en := c.add(logs.TypeGrant, logs.GrantBody{Principal: logs.Principal{Account: &ref}, Bundle: logs.KeyOf(bundle),
			Role: s.Role, Epoch: epoch, Envelope: logs.HashOf(env), Via: s.Via, Until: s.Until, Request: s.Request})
		if c.err != nil {
			return c.err
		}
		c.follow = append(c.follow, Followup{Log: vaultLog(vault), Entry: en.Ref(), Kind: FollowEnvelope,
			Target: s.Account, Payload: env})
	}
	// The mirror comes before the entries (SH-9), so the roles name the last entry they were decided on (RV-9). It is set
	// once more to what the log says, whether or not they land: another admin may have set it for the same position.
	var mirrors []Followup
	for _, s := range shares {
		mirrors = append(mirrors, mirrorOf(v.log, s.Account))
	}
	c.follow = append(c.follow, mirrors...)
	if err := e.stage(c.follow); err != nil {
		return err
	}
	at := v.log.Head().Seq
	for _, s := range shares {
		if err := e.cfg.Transport.SetVaultMember(ctx, vault, s.Account, string(s.Role), at); err != nil {
			return err
		}
	}
	return e.upload(ctx, w, c)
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

// servedVault fetches a vault log from its genesis and replays it for an entry that may follow objects waiting for an
// anchor (RotateVault, ReleaseVault): no entry signed with a superseded identity of the own account after the
// high-water mark and no such head after the head mark that waits for the own anchor (AN-2, logs.ErrStaleIdentity), every served entry valid (a
// pending anchor is the log's own state) and the mark contained (rollback, fork).
func (e *Engine) servedVault(ctx context.Context, w *ClientState, vault ID) (*logs.VaultLog, error) {
	hwm, _ := lookup(w.Logs.Vaults, vault[:], hwmKey)
	served, err := e.fetchLog(ctx, vaultLog(vault), 0)
	if err != nil {
		return nil, err
	}
	if err := e.consent(w, logs.NewVaultLog(vault, nil), served); err != nil {
		return nil, err
	}
	var scratch *logs.VaultLog
	// An entry may name a position of an account log beyond the copy (SY-8). The checks of AN-2 run again with it: the
	// own account may have been rotated.
	if err := e.recheck(ctx, w, func() (err error) {
		if err := e.staleSince(served, hwm.HWM.Seq); err != nil {
			return err
		}
		broken, err := e.staleHeads(ctx, w, vault)
		if err != nil {
			return err
		}
		scratch, err = logs.ReplayVault(vault, resolver{e}, served)
		if err := anchorPendingOnly(scratch, served, err); err != nil {
			return err
		}
		if scratch.Kind() == logs.VaultPersonal {
			return broken
		}
		return nil // the end of the chain is checked next (vaultEnd), and the user may name one that is broken
	}); err != nil {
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
	broken, err := e.staleHeads(ctx, e.st, vault)
	return cmp.Or(err, broken)
}

// staleHeads applies AN-2 to the head chain: a head after the persisted head mark (or after a later head mark of the
// device's own fork resolution, 05 §5) whose author is the own account at an account-log position of a superseded
// epoch may be a forgery by the removed authority (logs.ErrStaleIdentity). A vault without either is not checked. The
// chain up to a head that this device signed itself before it learned of the rotation is no forgery (written.go), nor is
// the one up to a head that the current identity signed: another own device anchored it for every verifier (AN-1). The
// check ends at a record that does not decode, which it returns as broken: no client accepts a head after it.
func (e *Engine) staleHeads(ctx context.Context, w *ClientState, vault ID) (broken, err error) {
	hs, ok := lookup(w.Heads, vault[:], headKey)
	if mark, _, has := headMark(w, vault); has {
		hs.Seq, ok = max(hs.Seq, mark.Seq), true
	}
	if !ok {
		return nil, nil
	}
	page, err := e.cfg.Transport.GetHeads(ctx, vault, hs.Seq+1)
	if err != nil {
		return nil, err
	}
	var stale error
	var last items.Hash
	for _, b := range page.Records {
		sh, err := decodeHead(b)
		if err != nil {
			return err, stale
		}
		switch {
		case stale == nil:
			if !e.staleHead(w, vault, sh) {
				continue
			}
			stale = fmt.Errorf("%w: head %d (AN-2)", logs.ErrStaleIdentity, sh.Head.Seq)
		case ID(sh.Head.Vault) != vault || sh.Head.Prev == nil || *sh.Head.Prev != last:
			return nil, stale // no successor of the stale head in this vault: it anchors nothing
		case sh.CheckSignature(items.Identity{Bundle: e.cfg.Account.Log().Epoch().Identity}) == nil:
			stale = nil
		}
		last = sh.HeadHash
	}
	return nil, stale
}

// staleHead reports whether a head names the own account as author with a superseded identity and is none that this
// device signed itself (AN-2).
func (e *Engine) staleHead(w *ClientState, vault ID, sh *items.SignedHead) bool {
	l, a := e.cfg.Account.Log(), sh.Head.Author
	if ID(a.Account) != l.Account() {
		return false
	}
	if signedHere(w, vault, Hash(sh.HeadHash)) {
		return false // the successor of an accepted head: no stale one precedes it
	}
	return l.EpochAt(a.Ref.Seq).Epoch < l.Epoch().Epoch
}

// decodeHead returns the signed head of a served record.
func decodeHead(record []byte) (*items.SignedHead, error) {
	rec, err := DecodeHeadRecord(record)
	if err != nil {
		return nil, err
	}
	sh, err := items.DecodeSignedHead(rec.Head)
	return sh, classify(err)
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
	if e.keys.complete(v.log) {
		return nil
	}
	return e.openKeys(ctx, d, v.log)
}

// openKeys opens the own keyring wraps and TK envelopes of the epochs of a validated vault log.
func (e *Engine) openKeys(ctx context.Context, d *account.Device, v *logs.VaultLog) error {
	if err := e.LoadAKChain(ctx, d); err != nil {
		return err
	}
	wraps, err := e.cfg.Transport.GetEnvelopes(ctx, WrapRecipient(account.BlobKeyring), 0)
	if err != nil {
		return err
	}
	for ep := uint64(0); ep <= v.Epoch(); ep++ {
		e.openKeyring(d, v, ep, wraps)
	}
	return e.openEnvelopes(ctx, d, v.Vault(), v)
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

// complete reports whether the keyring holds the key of every epoch of a validated vault log. Each key is compared with
// the log (VL-6): after a fork was resolved the same epoch can have another key.
func (k *Keyring) complete(v *logs.VaultLog) bool {
	for ep := uint64(0); ep <= v.Epoch(); ep++ {
		if v.CheckTK(ep, k.keys[v.Vault()][ep]) != nil {
			return false
		}
	}
	return true
}

// count returns the number of epochs with a key for a vault.
func (k *Keyring) count(vault ID) int { return len(k.keys[vault]) }
