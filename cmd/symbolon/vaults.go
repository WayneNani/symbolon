package main

import (
	"cmp"
	"context"
	"fmt"
	"strings"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// personalArg names the personal vault.
const personalArg = "personal"

// entry is one item of a vault as the CLI shows it: id, revision, the account that wrote the revision (IT-3) and
// plaintext (nil for an unsupported plaintext).
type entry struct {
	id     logs.ID
	rev    uint64
	author logs.ID
	plain  *items.Plain
}

// entries returns the items of a vault at the accepted head (tombstones included), sorted by id.
func (x *device) entries(vault logs.ID) ([]entry, error) {
	if x.e.entries == nil {
		return x.readEntries(vault)
	}
	return x.e.entries(func() ([]entry, error) { return x.readEntries(vault) })
}

// readEntries opens every accepted item of a vault. A vault the org's policy refuses to this device (13 PO-4…PO-6,
// 24 IP-17) fails the read, also when the device holds no state of it yet (a device paired without an IdP login,
// 07 HO-1). A vault of the own directory that waits for a release (03 AN-4) fails the read with that error. An item
// whose revision does not open fails the read (no blob for a vault restored from the local state
// but not synced in this run); a plaintext outside the schema is kept as an unsupported item.
func (x *device) readEntries(vault logs.ID) ([]entry, error) {
	if _, err := x.eng.HeldPolicy(vault); policyRefused(err) {
		return nil, err
	}
	if err, ok := x.waiting[vault]; ok {
		return nil, err // not synced in this run: it waits for a release (03 AN-4, 'vault release')
	}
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
		out = append(out, entry{id: logs.ID(t.Item), rev: t.Rev, author: logs.ID(rev.Header.Author.Account), plain: p})
	}
	return out, nil
}

// plains returns the plaintexts of the items of a vault.
func (x *device) plains(vault logs.ID) ([]*items.Plain, error) {
	es, err := x.entries(vault)
	out := make([]*items.Plain, 0, len(es))
	for _, en := range es {
		out = append(out, en.plain)
	}
	return out, err
}

// directory returns the secrets vaults recorded in the personal vault.
func (x *device) directory() ([]devicelayer.Vault, error) {
	ps, err := x.plains(x.personal())
	return devicelayer.Directory(ps), err
}

// everyVault returns the vaults that a command over all vaults reads: the personal vault, the own directory and the vaults
// shared with the account. A vault that this device cannot use now (it stops, 04 HD-11, is damaged, HD-12, or waits, 03
// AN-4) does not keep the others from the command: it is left out and named, and the command ends with complete. Why is in the
// notice of the refresh.
func (x *device) everyVault(from string) ([]logs.ID, error) {
	dir, err := x.directory()
	if err != nil {
		return nil, err
	}
	ids, out := []logs.ID{x.personal()}, []logs.ID{}
	for _, v := range dirIDs(dir) {
		if _, waits := x.waiting[v]; waits {
			out = append(out, v)
			continue
		}
		ids = append(ids, v)
	}
	ids = append(ids, x.shared...) // none of the directory (sharedVaults)
	out = append(out, x.held...)
	x.partial = len(out) > 0
	for _, v := range out {
		fmtNotice(x.e, fmt.Sprintf("vault %s is left out of the %s: this device cannot use it now, see the notice above",
			x.vaultName(v), from))
	}
	return ids, nil
}

// complete returns the exit code of a command that did its work but left a vault out (everyVault), so that a script does
// not take a partial export for a whole one; nil if none was left out.
func (x *device) complete() error {
	if x.partial {
		return exitIncomplete
	}
	return nil
}

// resolveVault returns the id of a vault by name: "" or "personal" is the personal vault, then the own directory,
// then the vaults shared with the account by the name they carry, then a hex id prefix of at least 8 digits.
func (x *device) resolveVault(name string) (logs.ID, error) {
	if name == "" || name == personalArg {
		return x.personal(), nil
	}
	dir, err := x.directory()
	if err != nil {
		return logs.ID{}, err
	}
	for _, v := range dir {
		if v.Name == name {
			return v.ID, nil
		}
	}
	var found []logs.ID
	for _, v := range x.shared {
		if t, ok := x.vaultTitle(v); ok && t == name {
			found = append(found, v)
		}
	}
	for _, v := range append(dirIDs(dir), x.shared...) {
		if len(name) >= 8 && strings.HasPrefix(v.String(), name) {
			found = append(found, v)
		}
	}
	if len(found) == 1 {
		return found[0], nil
	}
	if len(found) > 1 {
		return logs.ID{}, usageErr("%q names several vaults; use the vault id", name)
	}
	return logs.ID{}, x.notAccepted(name)
}

func dirIDs(dir []devicelayer.Vault) []logs.ID {
	out := make([]logs.ID, 0, len(dir))
	for _, v := range dir {
		out = append(out, v.ID)
	}
	return out
}

// vaultName returns the name of a vault id for display. Whoever administers a shared vault chose its name.
func (x *device) vaultName(id logs.ID) string { return oneLine(x.storedVaultName(id)) }

// storedVaultName returns the name of a vault id as it is stored, for records and exports.
func (x *device) storedVaultName(id logs.ID) string {
	if id == x.personal() {
		return personalArg
	}
	dir, _ := x.directory()
	for _, v := range dir {
		if v.ID == id {
			return v.Name
		}
	}
	if t, ok := x.vaultTitle(id); ok {
		return t
	}
	return id.String()
}

// signer returns the account's signer element at its account-log head (vault-log entries, 03 §5).
func (x *device) signer() logs.Signer {
	l := x.d.Log()
	return logs.Signer{Account: l.Account(), Ref: l.Head()}
}

// writeItem writes a new item: it never replaces an accepted revision, which the caller has not seen (04 SY-3a). Changes
// of an item build on the accepted revision (writeItemWith).
func (x *device) writeItem(ctx context.Context, vault, item logs.ID, p *items.Plain) error {
	return x.writeItemWith(ctx, vault, item, func(_ *items.RevisionKey, cur *items.Revision) (*items.Plain, error) {
		if cur != nil {
			return nil, errChanged
		}
		return p, nil
	})
}

// writeItemWith writes a new revision of item in vault (devicelayer.Session.WriteItem).
func (x *device) writeItemWith(ctx context.Context, vault, item logs.ID, build devicelayer.Build) error {
	if err := x.writable(); err != nil {
		return err
	}
	return x.layer().WriteItem(ctx, vault, item, false, build)
}

// cmdVault manages vaults: create [--shared] [--org O] NAME, list, audit NAME (privacy_cmds.go).
func cmdVault(ctx context.Context, e *env, args []string) error {
	if len(args) > 0 {
		if args[0] == "fork" {
			return cmdLogFork(ctx, e, logs.KindVault, args[1:]) // 03 FR-6…FR-8 (logfork_cmds.go)
		}
		if args[0] == "accept" || args[0] == "decline" {
			return cmdVaultConsent(ctx, e, args[0], args[1:]) // 05 SH-11 (consent_cmds.go)
		}
		if ok, err := vaultAccess(ctx, e, args); ok {
			return err
		}
	}
	fs := flags(e, "vault", "create [--shared] [--org <org>] <name> | list [--after <vault id>] | "+
		"audit <vault> [--limit N] | "+
		"accept <vault id> [--name <contact>] | decline <vault id> | release <vault> | rekey <vault> | "+
		"fork <vault> [show | accept | resolve]")
	shared := fs.Bool("shared", false, "a vault for sharing with other accounts (kind shared) instead of a secrets vault")
	org := fs.String("org", "", "owned by this org (implies --shared)")
	afterArg := fs.String("after", "", "list: show the waiting vaults after this one (a full vault id)")
	limit := fs.Int("limit", 50, "audit: the number of newest access records to show")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return usageErr("vault create [--shared] [--org <org>] <name> | list | accept <vault id> | decline <vault id> | " +
			"audit <vault> | release <vault> | rekey <vault>")
	}
	after, err := waitingSince(*afterArg)
	if err != nil {
		return err
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	switch {
	case pos[0] == "list" && len(pos) == 1:
		if *afterArg != "" {
			x.listWaiting(ctx, after)
			return nil
		}
		return x.listVaults(ctx)
	case pos[0] == "create" && len(pos) == 2:
		return x.createVault(ctx, pos[1], *shared, *org)
	case pos[0] == "audit" && len(pos) == 2:
		return x.vaultAudit(ctx, pos[1], *limit)
	case pos[0] == "release" && len(pos) == 2:
		return x.vaultRelease(ctx, pos[1])
	case pos[0] == "rekey" && len(pos) == 2:
		return x.vaultRekey(ctx, pos[1])
	}
	return usageErr("vault create [--shared] [--org <org>] <name> | list | accept <vault id> | decline <vault id> | " +
		"audit <vault> | release <vault> | rekey <vault>")
}

func (x *device) listVaults(ctx context.Context) error {
	dir, err := x.directory()
	if err != nil {
		return err
	}
	fmt.Fprintf(x.e.stdout, "%-24s %s\n", personalArg, x.personal())
	for _, v := range dir {
		fmt.Fprintln(x.e.stdout, x.vaultLine(v.Name, v.ID))
	}
	for _, v := range x.shared {
		until, _ := x.eng.OwnGrant(v)
		fmt.Fprintln(x.e.stdout, x.vaultLine(x.vaultName(v), v)+"  (shared with me"+untilNote(until)+x.ownerNote(v)+")")
	}
	x.listWaiting(ctx, logs.ID{})
	return nil
}

// vaultLine describes a vault: name, id, kind, owner and the other principals with their roles.
func (x *device) vaultLine(name string, id logs.ID) string {
	vl := x.eng.VaultLog(id)
	line := fmt.Sprintf("%-24s %s", oneLine(name), id)
	if vl.Len() == 0 {
		return line
	}
	line += "  " + string(vl.Kind())
	if o := vl.Owner(); o.Org != nil {
		line += ", org " + x.orgName(o.Org.Org) + x.policyNote(id)
	} else if o.Account.Account != x.d.Log().Account() {
		line += ", owner " + x.accountName(o.Account.Account)
	}
	var machines, members []string
	for _, p := range vl.Principals() {
		switch {
		case p.Principal.Machine != nil:
			machines = append(machines, shortID(p.ID))
		case p.ID != x.d.Log().Account():
			members = append(members, x.accountName(p.ID)+" ("+string(p.RoleAt(vl.Head().Seq))+untilNote(p.Until)+")")
		}
	}
	if len(members) > 0 {
		line += "  members: " + strings.Join(members, ", ")
	}
	if len(machines) > 0 {
		line += "  machines: " + strings.Join(machines, ", ")
	}
	for _, bg := range vl.BreakGlasses() {
		line += "  break-glass: " + x.accountName(bg.Responder.Account) + " (" + string(bg.Role) + ")"
	}
	return line
}

// createVault creates a vault owned by the account or an org (VL-1, VL-2; core/sync Engine.CreateVault: genesis
// signed by the identity, TK in the keyring), a name record inside the vault (members read it) and a directory
// record in the personal vault.
func (x *device) createVault(ctx context.Context, name string, shared bool, orgName string) error {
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
	kind := logs.VaultSecrets
	var org *logs.ID
	if shared {
		kind = logs.VaultShared
	}
	if orgName != "" {
		id, err := x.resolveOrg(orgName)
		if err != nil {
			return err
		}
		kind, org = logs.VaultShared, &id
	}
	v, err := x.eng.CreateVault(ctx, x.d, kind, org)
	if err != nil {
		return err
	}
	if _, err := x.eng.SyncVault(ctx, v); err != nil {
		return err
	}
	// A record that is saved but not read back must not leave a vault without the others. Each vault has a chain of its own.
	var named, listed devicelayer.Unread
	if kind == logs.VaultShared {
		if err := named.Next(x.writeItem(ctx, v, logs.NewID(),
			devicelayer.NewRecord(devicelayer.TagVaultName, name, nil))); err != nil {
			return err
		}
	}
	if err := listed.Next(x.addRecord(ctx, devicelayer.TagVault, name,
		map[string]string{devicelayer.LabelVault: v.String()})); err != nil {
		return err
	}
	fmt.Fprintf(x.e.stdout, "Created %s vault %s (%s).\n", kind, name, v)
	if org == nil {
		return cmp.Or(named.Err, listed.Err)
	}
	// The policy check passed for CreateVault and the writes above moments ago; it fails here only if the IdP login
	// ran out in between, and GrantAdmins would then fail with the same refusal.
	p, err := x.eng.HeldPolicy(v)
	if err != nil {
		return err
	}
	if p.IdP != nil {
		x.linkIdPVault(ctx, *org, v) // spec/24 IP-15
	}
	granted, err := x.eng.GrantAdmins(ctx, x.d, v) // 13 PO-7: admin_access
	if err != nil {
		return err
	}
	for _, a := range granted {
		fmt.Fprintf(x.e.stdout, "Granted %s admin (the org's policy sets admin_access).\n", x.accountName(a))
	}
	return cmp.Or(named.Err, listed.Err)
}
