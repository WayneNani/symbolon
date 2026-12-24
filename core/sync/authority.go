package sync

import (
	"fmt"
	"slices"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

// Authority adapts the client's validated logs (logs.Access over vault logs and the authors' account logs) to
// items.WriteAuthority. It adds the alternative anchor of AN-1 at head level (OI-26): a head signed with an identity
// that a later rotate superseded is anchored not only by a later head of the same author (core/items checks that
// along the chain) but also by a later vault-log entry, signed by another principal, that takes the author's write
// away or releases the author (04 HD-3). Writer then reports the identity as not superseded.
type Authority struct {
	access *logs.Access
	vaults map[ID]*logs.VaultLog
}

var _ items.WriteAuthority = (*Authority)(nil)

// NewAuthority returns an Authority that resolves authors' account logs through res.
func NewAuthority(res logs.Resolver) *Authority {
	return &Authority{access: logs.NewAccess(res), vaults: map[ID]*logs.VaultLog{}}
}

// AddVault registers (or replaces) the validated copy of a vault log.
func (a *Authority) AddVault(v *logs.VaultLog) {
	a.access.AddVault(v)
	a.vaults[v.Vault()] = v
}

// VaultEpoch implements items.WriteAuthority.
func (a *Authority) VaultEpoch(vault items.ID, p items.LogRef) (uint64, error) {
	return a.access.VaultEpoch(ID(vault), toLogRef(p))
}

// Writer implements items.WriteAuthority (IT-3, HD-3, SR-2) with the alternative anchor of AN-1 (OI-26).
func (a *Authority) Writer(vault items.ID, p items.LogRef, author items.Author) (items.Identity, error) {
	info, err := a.access.Writer(ID(vault), toLogRef(p), logs.Signer{Account: ID(author.Account), Ref: toLogRef(author.Ref)})
	if err != nil {
		return items.Identity{}, err
	}
	id := items.Identity{Bundle: info.Bundle, Superseded: info.Superseded, RotatedAt: info.ByRotateAt}
	if !info.Superseded {
		return id, nil
	}
	if a.removedLater(a.vaults[ID(vault)], p.Seq, ID(author.Account)) {
		return items.Identity{Bundle: info.Bundle}, nil
	}
	return id, nil
}

// errNoLog reports a vault without a validated log.
var errNoLog = fmt.Errorf("%w: no validated log of the vault", ErrInvalid)

// Barriers implements items.WriteAuthority (HD-11).
func (a *Authority) Barriers(vault items.ID) ([]items.Barrier, error) {
	v, ok := a.vaults[ID(vault)]
	if !ok {
		return nil, errNoLog
	}
	var out []items.Barrier
	for _, b := range v.Barriers() {
		out = append(out, toBarrier(b))
	}
	return out, nil
}

func toBarrier(b logs.Barrier) items.Barrier {
	out := items.Barrier{Seq: b.Seq}
	if h, named := b.Head.Head(); named {
		out.Head = &items.HeadRef{Seq: h.Seq, Hash: items.Hash(h.Hash)}
	}
	return out
}

// removedLater reports whether an entry after seq from in the usable part of the vault log, signed by another
// principal, removes account's write or releases account (AN-1, AN-4; 04 HD-3): the account holds write or admin
// before the entry and neither after it (a revoke or set-role of the account), or the entry is an anchor whose
// release names the account. Entries that leave the account's rights as they were do not anchor, also when the
// account had already given up write itself. The usable part ends before the first entry that waits for an anchor
// (AN-1), so a removal signed with a superseded identity counts only once that signer is anchored or its
// obligations were cleared in turn.
func (a *Authority) removedLater(v *logs.VaultLog, from uint64, account ID) bool {
	head := v.Head().Seq
	for s := from + 1; s <= head; s++ {
		e, _ := v.Entry(s)
		if e.Signers[0].Account == account {
			continue
		}
		if removes(v, e, account) {
			return true
		}
	}
	return false
}

// removes reports whether the usable entry e (seq ≥ 1) takes write from account or releases it (AN-4).
func removes(v *logs.VaultLog, e *logs.Entry, account ID) bool {
	prev, _ := v.Entry(e.Seq - 1)
	before, _ := v.RoleAt(account, prev.Ref())
	after, _ := v.RoleAt(account, e.Ref())
	if canWrite(before) && !canWrite(after) {
		return true
	}
	return releases(e, account)
}

// releases reports whether e is an anchor whose release list names account (AN-4).
func releases(e *logs.Entry, account ID) bool {
	if e.Type != logs.TypeAnchor {
		return false
	}
	b := logs.CheckedBody[logs.VaultAnchorBody](e.Body)
	return slices.Contains(b.Release, account)
}

func canWrite(r logs.Role) bool {
	switch r {
	case logs.RoleWrite, logs.RoleAdmin:
		return true
	default:
		return false
	}
}

func toLogRef(p items.LogRef) logs.LogRef { return logs.LogRef{Seq: p.Seq, Hash: logs.Hash(p.Hash)} }

func toItemsRef(p logs.LogRef) items.LogRef {
	return items.LogRef{Seq: p.Seq, Hash: items.Hash(p.Hash)}
}

// Keyring is the client's set of vault keys that passed their tk_commit check (TK-1, VL-6). It implements
// items.KeySource.
type Keyring struct {
	keys map[ID]map[uint64]crypto.Secret
}

var _ items.KeySource = (*Keyring)(nil)

// NewKeyring returns an empty keyring.
func NewKeyring() *Keyring { return &Keyring{keys: map[ID]map[uint64]crypto.Secret{}} }

// Add stores a TK from the account's own keyring (TK-2) after checking it against tk_commit of its epoch in the
// validated vault log (logs.ErrTKCommit otherwise).
func (k *Keyring) Add(v *logs.VaultLog, epoch uint64, tk crypto.Secret) error {
	if err := v.CheckTK(epoch, tk); err != nil {
		return err
	}
	k.put(v.Vault(), epoch, tk)
	return nil
}

// AddEnvelope opens a TK envelope addressed to principal that the entry with hash entry references (VL-6, SC-6)
// and stores its keys. Failures are logs.ErrEnvelope or logs.ErrTKCommit.
func (k *Keyring) AddEnvelope(v *logs.VaultLog, recipient *crypto.AuthorityKeys, principal ID, entry Hash,
	envelope []byte) error {
	tks, err := v.OpenTK(recipient, principal, entry, envelope)
	if err != nil {
		return err
	}
	for _, tk := range tks {
		k.put(v.Vault(), tk.Epoch, tk.Key)
	}
	return nil
}

func (k *Keyring) put(vault ID, epoch uint64, tk crypto.Secret) {
	m, ok := k.keys[vault]
	if !ok {
		m = map[uint64]crypto.Secret{}
		k.keys[vault] = m
	}
	m[epoch] = append(crypto.Secret{}, tk...)
}

// TK implements items.KeySource; an unknown vault or epoch is ErrNoKey.
func (k *Keyring) TK(vault items.ID, epoch uint64) (crypto.Secret, error) {
	tk, ok := k.keys[ID(vault)][epoch]
	if !ok {
		return nil, ErrNoKey
	}
	return tk, nil
}
