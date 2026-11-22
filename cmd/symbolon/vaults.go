package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
)

// Vault directory (phase 1): vault logs carry no names, so the names of the account's secrets vaults are kept as
// items in the personal vault (E2E-encrypted, synced between the own devices): type note, title = vault name, tag
// dirTag and one text field labelled dirLabel with the vault id in hex. Item lists of the personal vault hide them.
const (
	dirTag      = "symbolon:vault"
	dirLabel    = "vault-id"
	personalArg = "personal"
)

type vaultRef struct {
	name string
	id   logs.ID
}

// entry is one item of a vault as the CLI shows it: id, revision and plaintext (nil for an unsupported plaintext).
type entry struct {
	id    logs.ID
	rev   uint64
	plain *items.Plain
}

// isDirectory reports whether an item is a vault-directory record.
func isDirectory(p *items.Plain) bool { return p != nil && slices.Contains(p.Tags, dirTag) }

// entries returns the items of a vault at the accepted head (tombstones included), sorted by id.
func (x *device) entries(vault logs.ID) ([]entry, error) {
	var out []entry
	for _, t := range x.eng.VaultState(vault).Triples() {
		rev, err := x.eng.Open(vault, logs.ID(t.Item))
		if err != nil {
			return nil, err
		}
		p, err := rev.Plain()
		if err != nil {
			p = nil // outside the schema (IT-13): shown as unsupported
		}
		out = append(out, entry{id: logs.ID(t.Item), rev: t.Rev, plain: p})
	}
	return out, nil
}

// directory returns the secrets vaults recorded in the personal vault.
func (x *device) directory() ([]vaultRef, error) {
	es, err := x.entries(x.personal())
	if err != nil {
		return nil, err
	}
	var out []vaultRef
	for _, en := range es {
		if !isDirectory(en.plain) || en.plain.IsTombstone() {
			continue
		}
		for _, f := range en.plain.Fields {
			if f.Label != dirLabel {
				continue
			}
			b, err := hex.DecodeString(f.Value)
			if err != nil || len(b) != logs.IDSize {
				continue
			}
			out = append(out, vaultRef{name: en.plain.Title, id: logs.ID(b)})
		}
	}
	return out, nil
}

// resolveVault returns the id of a vault by name: "" or "personal" is the personal vault.
func (x *device) resolveVault(name string) (logs.ID, error) {
	if name == "" || name == personalArg {
		return x.personal(), nil
	}
	dir, err := x.directory()
	if err != nil {
		return logs.ID{}, err
	}
	for _, v := range dir {
		if v.name == name {
			return v.id, nil
		}
	}
	return logs.ID{}, fmt.Errorf("%w: no vault named %q (symbolon vault list)", sync.ErrNotFound, name)
}

// vaultName returns the name of a vault id for display.
func (x *device) vaultName(id logs.ID) string {
	if id == x.personal() {
		return personalArg
	}
	dir, _ := x.directory()
	for _, v := range dir {
		if v.id == id {
			return v.name
		}
	}
	return id.String()
}

// syncSecretsVault syncs a secrets vault of the directory: its log, then its keys from the keyring (TK-2, older AK
// epochs through the ak-prev chain), then its heads (SY-4).
func (x *device) syncSecretsVault(ctx context.Context, vault logs.ID) error {
	if err := x.eng.SyncVaultLog(ctx, vault); err != nil {
		return err
	}
	vl := x.eng.VaultLog(vault)
	envs, err := x.conn.GetEnvelopes(ctx, sync.WrapRecipient(account.BlobKeyring), 0)
	if err != nil {
		return err
	}
	for ep := uint64(0); ep <= vl.Epoch(); ep++ {
		for _, env := range envs {
			tk, err := x.d.OpenKeyring(vl, ep, env.Payload)
			if err != nil {
				continue
			}
			if err := x.eng.AddTK(vault, ep, tk); err != nil {
				return err
			}
			break
		}
	}
	_, err = x.eng.SyncVault(ctx, vault)
	return err
}

// keyringAD is the associated data of a keyring wrap (02 §11 wrap/tk).
type keyringAD struct {
	Account logs.ID `cbor:"account"`
	AKEpoch uint64  `cbor:"ak_epoch"`
	Vault   logs.ID `cbor:"vault"`
	Epoch   uint64  `cbor:"epoch"`
}

// storeKeyring stores Wrap(AK_e, "tk", {account, ak_epoch, vault, epoch}, TK) in the account's keyring (TK-2).
func (x *device) storeKeyring(ctx context.Context, vault logs.ID, epoch uint64, tk crypto.Secret) error {
	ad, _ := cbor.Marshal(keyringAD{Account: x.d.Log().Account(), AKEpoch: x.d.AKEpoch(), Vault: vault, Epoch: epoch})
	w, err := crypto.Wrap(x.d.AK(), "tk", ad, tk)
	if err != nil {
		return err
	}
	_, err = x.conn.PutEnvelope(ctx, sync.Envelope{ID: logs.NewID(), Recipient: sync.WrapRecipient(account.BlobKeyring),
		Payload: w})
	return err
}

// signer returns the account's signer element at its account-log head (vault-log entries, 03 §5).
func (x *device) signer() logs.Signer {
	l := x.d.Log()
	return logs.Signer{Account: l.Account(), Ref: l.Head()}
}

// writeItem seals a new revision of item in vault and writes a head (SY-3: after a lost race the vault is synced
// and the revision written once more).
func (x *device) writeItem(ctx context.Context, vault, item logs.ID, p *items.Plain) error {
	if err := x.writable(); err != nil {
		return err
	}
	var err error
	for range 2 {
		if err = x.tryWrite(ctx, vault, item, p); !errors.Is(err, sync.ErrConflict) {
			return err
		}
		if _, err := x.eng.SyncVault(ctx, vault); err != nil {
			return err
		}
	}
	return err
}

func (x *device) tryWrite(ctx context.Context, vault, item logs.ID, p *items.Plain) error {
	rev := uint64(0)
	if t, found := x.eng.VaultState(vault).Lookup(items.ID(item)); found {
		rev = t.Rev + 1
	}
	pos, epoch := x.eng.Position(vault)
	tk, err := x.eng.Keys().TK(items.ID(vault), epoch)
	if err != nil {
		return err
	}
	s, err := items.Seal(items.NewRevisionKey(items.ID(vault), items.ID(item), rev), tk, x.d.Identity(),
		items.SealParams{Epoch: epoch, VaultLog: pos, Author: x.eng.Author()}, p)
	if err != nil {
		return err
	}
	step, err := x.eng.NextHead(vault, x.d.Identity(), []*items.Sealed{s})
	if err != nil {
		return err
	}
	_, err = x.eng.WriteHead(ctx, vault, step, []*items.Sealed{s})
	return err
}

// cmdVault manages secrets vaults: create NAME, list.
func cmdVault(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "vault", "create <name> | list")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return usageErr("vault create <name> | list")
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	switch {
	case pos[0] == "list" && len(pos) == 1:
		return x.listVaults()
	case pos[0] == "create" && len(pos) == 2:
		return x.createVault(ctx, pos[1])
	}
	return usageErr("vault create <name> | list")
}

func (x *device) listVaults() error {
	dir, err := x.directory()
	if err != nil {
		return err
	}
	fmt.Fprintf(x.e.stdout, "%-24s %s\n", personalArg, x.personal())
	for _, v := range dir {
		var machines []string
		for _, p := range x.eng.VaultLog(v.id).Principals() {
			if p.Principal.Machine != nil {
				machines = append(machines, shortID(p.ID))
			}
		}
		line := fmt.Sprintf("%-24s %s", v.name, v.id)
		if len(machines) > 0 {
			line += "  machines: " + strings.Join(machines, ", ")
		}
		fmt.Fprintln(x.e.stdout, line)
	}
	return nil
}

// createVault creates a secrets vault owned by the account (VL-1, VL-2): genesis signed by the identity, TK in the
// keyring, a directory record in the personal vault.
func (x *device) createVault(ctx context.Context, name string) error {
	if err := x.writable(); err != nil {
		return err
	}
	if err := machine.CheckName(name); err != nil {
		return usageErr("invalid vault name %q (1–64 characters, no spaces, '/' or '@')", name)
	}
	if name == personalArg {
		return usageErr("%q is reserved", name)
	}
	if _, err := x.resolveVault(name); err == nil {
		return cliError("a vault named " + name + " exists")
	}
	v := logs.NewID()
	tk := make(crypto.Secret, crypto.KeySize)
	_, _ = rand.Read(tk)
	l := x.d.Log()
	g, err := logs.NewEntry(logs.Draft{Log: logs.LogID{Kind: logs.KindVault, ID: v}, Type: logs.TypeGenesis,
		Time: x.e.clock(), Signers: []logs.Signer{x.signer()},
		Body: logs.VaultGenesisBody{Vault: v, Owner: logs.Owner{Account: &logs.AccountRef{Account: l.Account(),
			Genesis: l.GenesisKid()}}, Kind: logs.VaultSecrets, TKCommit: logs.TKCommit(v, 0, tk)}})
	if err != nil {
		return err
	}
	if err := x.eng.AppendVault(ctx, v, []*logs.Entry{g.Sign(x.d.Identity())}); err != nil {
		return err
	}
	if err := x.eng.AddTK(v, 0, tk); err != nil {
		return err
	}
	if err := x.storeKeyring(ctx, v, 0, tk); err != nil {
		return err
	}
	rec := &items.Plain{Type: items.TypeNote, Title: name, Tags: []string{dirTag},
		Fields: []items.Field{{Kind: items.KindText, Label: dirLabel, Value: v.String()}}}
	if err := x.writeItem(ctx, x.personal(), logs.NewID(), rec); err != nil {
		return err
	}
	if _, err := x.eng.SyncVault(ctx, v); err != nil {
		return err
	}
	fmt.Fprintf(x.e.stdout, "Created secrets vault %s (%s).\n", name, v)
	return nil
}
