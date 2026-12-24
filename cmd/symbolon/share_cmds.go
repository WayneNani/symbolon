package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
)

// Sharing (spec/05 §8, §9): contacts, orgs, groups, shared vaults. Names are local: logs carry ids only, so the
// names of orgs, groups and contacts are records in the personal vault (like the vault directory), and the name of a
// shared vault is a record inside the vault itself, readable by every member.
const (
	orgTag       = "symbolon:org"
	groupTag     = "symbolon:group"
	contactTag   = "symbolon:contact"
	vaultNameTag = "symbolon:vault-name"
	orgLabel     = "org-id"
	genesisLabel = "org-genesis" // the org's genesis hash: the record keeps the org pin (02 PN-4, 07 §2)
	groupLabel   = "group-id"
	accountLabel = "account-id"
)

// record is a named directory record of the personal vault.
type record struct {
	name   string
	fields map[string]string
}

// records returns the directory records with a tag.
func (x *device) records(tag string) ([]record, error) {
	es, err := x.entries(x.personal())
	if err != nil {
		return nil, err
	}
	var out []record
	for _, en := range es {
		if !hasTag(en.plain, tag) {
			continue
		}
		r := record{name: en.plain.Title, fields: map[string]string{}}
		for _, f := range en.plain.Fields {
			r.fields[f.Label] = f.Value
		}
		out = append(out, r)
	}
	return out, nil
}

// hasTag reports whether an item carries a tag. A tombstone carries no tags (items rejects them), so it never
// matches; an item outside the schema (nil) neither.
func hasTag(p *items.Plain, tag string) bool { return p != nil && slices.Contains(p.Tags, tag) }

// addRecord writes a directory record into the personal vault.
func (x *device) addRecord(ctx context.Context, tag, name string, fields map[string]string) error {
	p := &items.Plain{Type: items.TypeNote, Title: name, Tags: []string{tag}}
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		p.Fields = append(p.Fields, items.Field{Kind: items.KindText, Label: k, Value: fields[k]})
	}
	return x.writeItem(ctx, x.personal(), logs.NewID(), p)
}

// idField parses a hex id field of a record.
func idField(r record, label string) (logs.ID, bool) {
	b, err := hex.DecodeString(r.fields[label])
	if err != nil || len(b) != logs.IDSize {
		return logs.ID{}, false
	}
	return logs.ID(b), true
}

// orgFields are the fields of an org record: the id and the genesis hash, so that a device that joins without a
// handover can pin the org from the personal vault (PN-4, 07 §2; OI-83).
func orgFields(ref logs.OrgRef) map[string]string {
	return map[string]string{orgLabel: ref.Org.String(), genesisLabel: ref.Genesis.String()}
}

// orgRef returns the OrgRef an org record names; records written before they carried the genesis have none.
func orgRef(r record) (logs.OrgRef, bool) {
	org, ok := idField(r, orgLabel)
	if !ok {
		return logs.OrgRef{}, false
	}
	b, err := hex.DecodeString(r.fields[genesisLabel])
	if err != nil || len(b) != logs.HashSize {
		return logs.OrgRef{}, false
	}
	return logs.OrgRef{Org: org, Genesis: logs.Hash(b)}, true
}

// resolveOrg returns the id of an org by its local name.
func (x *device) resolveOrg(name string) (logs.ID, error) {
	rs, err := x.records(orgTag)
	if err != nil {
		return logs.ID{}, err
	}
	for _, r := range rs {
		if id, ok := idField(r, orgLabel); ok && r.name == name {
			return id, nil
		}
	}
	return logs.ID{}, fmt.Errorf("%w: no org named %q (symbolon org create / join)", sync.ErrNotFound, name)
}

// orgName returns the local name of an org id for display.
func (x *device) orgName(id logs.ID) string {
	rs, _ := x.records(orgTag)
	for _, r := range rs {
		if oid, ok := idField(r, orgLabel); ok && oid == id {
			return oneLine(r.name)
		}
	}
	return shortID(id)
}

// resolveAccount returns the account id of a contact name or a handle the server resolves.
func (x *device) resolveAccount(ctx context.Context, who string) (logs.ID, error) {
	rs, err := x.records(contactTag)
	if err != nil {
		return logs.ID{}, err
	}
	for _, r := range rs {
		if id, ok := idField(r, accountLabel); ok && r.name == who {
			return id, nil
		}
	}
	return x.e.net.Resolve(ctx, x.f.Server, who)
}

// accountName returns the contact name of an account id, or its short id, for display.
func (x *device) accountName(id logs.ID) string {
	name, known := x.contactOf(id)
	if !known {
		return shortID(id)
	}
	return oneLine(name)
}

// contactOf returns the contact name of an account id as it is stored; known is false without one.
func (x *device) contactOf(id logs.ID) (name string, known bool) {
	if id == x.d.Log().Account() {
		return "me", true
	}
	rs, _ := x.records(contactTag)
	for _, r := range rs {
		if aid, ok := idField(r, accountLabel); ok && aid == id {
			return r.name, true
		}
	}
	return "", false
}

// rememberContact records the name of an account once.
func (x *device) rememberContact(ctx context.Context, name string, id logs.ID) error {
	if _, known := x.contactOf(id); known {
		return nil
	}
	return x.addRecord(ctx, contactTag, name, map[string]string{accountLabel: id.String()})
}

// printSafety prints an account's pin and the safety number to compare (01 §11, PN-1).
func (x *device) printSafety(name string, pin sync.Pin) {
	sn := crypto.SafetyNumber(x.d.Log().GenesisKid(), pin.Account.Genesis)
	fmt.Fprintf(x.e.stdout, "%s (%s), pin %s\n  safety number: %s\n", name, shortID(pin.Account.Account), pin.State, sn)
}

// contactUsage is the usage of 'symbolon contact'.
const contactUsage = "contact add <handle> | verify <name> <safety number> | list | fork <name> [show | accept]"

// cmdContact manages contacts: add <handle>, verify <name> <safety number>, list, fork <name> [show | accept].
func cmdContact(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "contact", "add <handle> | verify [--accept-change] <name> <safety number> | list | "+
		"fork <name> [show | accept]")
	accept := fs.Bool("accept-change", false, "accept a changed key after comparing the new safety number")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return usageErr("%s", contactUsage)
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	switch {
	case pos[0] == "add" && len(pos) == 2:
		return x.contactAdd(ctx, pos[1])
	case pos[0] == "verify" && len(pos) >= 3:
		return x.contactVerify(ctx, pos[1], strings.Join(pos[2:], " "), *accept)
	case pos[0] == "list" && len(pos) == 1:
		return x.contactList()
	case pos[0] == "fork":
		return x.contactFork(ctx, pos[1:])
	}
	return usageErr("%s", contactUsage)
}

// contactAdd validates an account's log (the server lets only accounts that share a vault or an org read each
// other's logs), pins it tofu (PN-1) and shows the safety number to compare.
func (x *device) contactAdd(ctx context.Context, handle string) error {
	id, err := x.resolveAccount(ctx, handle)
	if err != nil {
		return err
	}
	pin, err := x.eng.Contact(ctx, id)
	if err != nil {
		return x.keyChange(ctx, id, err)
	}
	if err := x.rememberContact(ctx, handle, id); err != nil {
		return err
	}
	x.printSafety(handle, pin)
	if pin.State != sync.PinVerified {
		fmt.Fprintf(x.e.stdout, "Compare the safety number with %s (in person or by a call), then run:\n  symbolon contact "+
			"verify %s <safety number>\n", handle, handle)
	}
	return nil
}

// keyChange explains crypto.ErrKeyChanged (PN-3): sharing with the account stops until the user compared the new
// safety number and accepted it.
func (x *device) keyChange(ctx context.Context, id logs.ID, err error) error {
	if !errors.Is(err, crypto.ErrKeyChanged) {
		return err
	}
	if sn, serr := x.eng.ServedSafetyNumber(ctx, id); serr == nil {
		fmt.Fprintf(x.e.stderr, "The server now presents another key for %s. Its safety number would be:\n  %s\n"+
			"Only if %s confirms this number, run: symbolon contact verify --accept-change %s <safety number>\n",
			x.accountName(id), sn, x.accountName(id), x.accountName(id))
	}
	return err
}

func (x *device) contactVerify(ctx context.Context, name, typed string, accept bool) error {
	id, err := x.resolveAccount(ctx, name)
	if err != nil {
		return err
	}
	if accept {
		err = x.eng.AcceptKeyChange(ctx, id, typed)
	} else {
		err = x.eng.VerifyContact(ctx, id, typed)
	}
	if errors.Is(err, sync.ErrMismatch) {
		return fmt.Errorf("%w: the safety numbers differ; do not share with %s", err, name)
	}
	if err != nil {
		return err
	}
	if err := x.rememberContact(ctx, name, id); err != nil {
		return err
	}
	fmt.Fprintf(x.e.stdout, "%s is verified.\n", name)
	return nil
}

func (x *device) contactList() error {
	for _, p := range x.eng.State().Peers {
		if p.State == sync.PinSeen {
			continue
		}
		x.printSafety(x.accountName(p.Account.Account), p)
	}
	return nil
}

// cmdOrg manages orgs (03 §6, 05 §8): create, invite, join, admit, members, remove.
func cmdOrg(ctx context.Context, e *env, args []string) error {
	if len(args) > 0 {
		if args[0] == "fork" {
			return cmdLogFork(ctx, e, logs.KindOrg, args[1:]) // 03 FR-6…FR-8 (logfork_cmds.go)
		}
		if args[0] == "idp" {
			return cmdOrgIdP(ctx, e, args[1:]) // spec/24 (idp_cmds.go)
		}
		if args[0] == "directory" {
			return cmdOrgDirectory(ctx, e, args[1:]) // spec/24 §6 (directory_cmds.go)
		}
	}
	const use = "create <name> | invite <org> | join <invitation> [--name <name>] | admit <org> | members <org> | " +
		"remove <org> <member> | role <org> <member> owner|admin|member | propose <org> threshold <n> | " +
		"propose <org> policy <key>=<value>... | proposals <org> | approve <org> <proposal> | " +
		"withdraw <org> <proposal> [--cancel] | policy <org> | invitations <org> | access <org> | reconcile <org> | " +
		"offboard <org> <member> | release <org> | fork <org> [show | accept | resolve] | idp login|status|reset <org> … | " +
		"directory <org> --scim <url> --group <name> | --file <path>"
	fs := flags(e, "org", use)
	name := fs.String("name", "", "local name of the joined org")
	cancel := fs.Bool("cancel", false, "withdraw: also cancel the proposal in the org log (13 QR-7)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) < 2 {
		return usageErr("org %s", use)
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	switch {
	case pos[0] == "create" && len(pos) == 2:
		return x.orgCreate(ctx, pos[1])
	case pos[0] == "invite" && len(pos) == 2:
		return x.orgInvite(ctx, pos[1])
	case pos[0] == "join" && len(pos) == 2:
		return x.orgJoin(ctx, pos[1], *name)
	case pos[0] == "admit" && len(pos) == 2:
		return x.orgAdmit(ctx, pos[1])
	case pos[0] == "members" && len(pos) == 2:
		return x.orgMembers(ctx, pos[1])
	case pos[0] == "remove" && len(pos) == 3:
		return x.orgRemove(ctx, pos[1], pos[2])
	case pos[0] == "role" && len(pos) == 4:
		return x.orgRole(ctx, pos[1], pos[2], pos[3])
	case pos[0] == "release" && len(pos) == 2:
		return x.orgRelease(ctx, pos[1])
	}
	return x.orgTeam(ctx, pos, *cancel, use)
}

// orgRole changes the org role of a member (set-role in the quorum format, OL-6, 05 SH-10) after the user confirmed
// the decoded change (QU-4).
func (x *device) orgRole(ctx context.Context, name, who, role string) error {
	r := logs.OrgRole(role)
	switch r {
	case logs.OrgOwner, logs.OrgAdmin, logs.OrgMember:
	default:
		return usageErr("role must be owner, admin or member")
	}
	if err := x.writable(); err != nil {
		return err
	}
	org, err := x.resolveOrg(name)
	if err != nil {
		return err
	}
	id, err := x.member(ctx, who)
	if err != nil {
		return err
	}
	o, err := x.eng.SyncOrg(ctx, org)
	if err != nil {
		return err
	}
	cur, _ := o.RoleAt(id, o.Head()) // the head is usable
	if !yes(x.e, fmt.Sprintf("Set the role of %s in %s from %s to %s (org quorum change)? [y/N] ", x.personName(id),
		name, orgRoleName(cur), role)) {
		return sync.ErrDeclined
	}
	q, err := x.eng.SetOrgRole(ctx, x.d, org, id, r)
	if err != nil {
		return err
	}
	x.reportQuorum(name, q, fmt.Sprintf("%s is now %s of %s.", who, role, name))
	return nil
}

// orgRelease releases the accounts whose entries in an org log wait for an anchor they may not append, because they
// are neither owner nor admin any more (03 AN-4, 05 RV-2b, OI-272): it lists the entries the release accepts, asks,
// and signs the release only on what it showed. If more waits by then, it shows the new list and asks again.
func (x *device) orgRelease(ctx context.Context, name string) error {
	if err := x.writable(); err != nil {
		return err
	}
	org, err := x.resolveOrg(name)
	if err != nil {
		return err
	}
	return x.untilShown(name, func(ask func(string) bool) error { return x.orgReleaseShown(ctx, org, name, ask) })
}

// maxUnasked bounds the attempts of a release that conflicts before it could ask.
const maxUnasked = 5

// untilShown runs a release, which shows what it accepts and asks, again as long as something was added while the user
// decided (sync.ErrConflict): every round needs a new answer. A conflict before the question (the server never serves the
// same state twice) has nobody who ends the loop, so it is repeated only a few times.
func (x *device) untilShown(name string, release func(ask func(question string) bool) error) error {
	for unasked := 0; ; {
		asked := false
		err := release(func(question string) bool {
			asked = true
			return yes(x.e, question)
		})
		if !errors.Is(err, sync.ErrConflict) {
			return err
		}
		if asked {
			unasked = 0
			fmtNotice(x.e, fmt.Sprintf("%s changed while you decided. Nothing was released: look at the new list", name))
			continue
		}
		if unasked++; unasked == maxUnasked {
			return cliError(name + " changes all the time, so what the release accepts cannot be shown. Nothing was " +
				"released: run the command again later")
		}
	}
}

func (x *device) orgReleaseShown(ctx context.Context, org logs.ID, name string, ask func(string) bool) error {
	r, err := x.eng.Releasable(ctx, org)
	if err != nil {
		return err
	}
	if len(r.Objects) == 0 {
		fmt.Fprintf(x.e.stdout, "Nothing in %s waits for an account that cannot anchor.\n", name)
		return nil
	}
	fmt.Fprintf(x.e.stdout, "These entries of %s were signed with an identity their account has replaced since, and "+
		"that account is no longer owner or admin:\n", name)
	for _, o := range r.Objects {
		fmt.Fprintf(x.e.stdout, "  seq %-4d %-14s by %s\n", o.Seq, o.Type, x.personName(o.Account))
	}
	var names []string
	for _, id := range r.Accounts() {
		names = append(names, x.personName(id))
	}
	if !ask(fmt.Sprintf("Accept them and release %s (ask them whether they made these changes)? [y/N] ",
		strings.Join(names, ", "))) {
		return sync.ErrDeclined
	}
	_, err = x.eng.ReleaseOrg(ctx, x.d, org, r)
	if err != nil && !errors.Is(err, logs.ErrAnchorPending) {
		return err
	}
	fmt.Fprintf(x.e.stdout, "Released %s in %s.\n", strings.Join(names, ", "), name)
	if err != nil {
		fmtNotice(x.e, fmt.Sprintf("org %s still waits for the anchor of an owner or admin: %s", name, describe(err)))
	}
	return nil
}

// vaultRelease releases the accounts whose entries or heads in a vault wait for an anchor they cannot write (03 AN-4,
// 04 HD-3, 05 RV-2b, OI-297): entries of an account that is no longer admin, heads of an author that holds neither
// write nor admin. It lists what the release accepts, asks, and signs the release only on the position it showed.
func (x *device) vaultRelease(ctx context.Context, name string) error {
	if err := x.writable(); err != nil {
		return err
	}
	v, err := x.releaseTarget(ctx, name)
	if err != nil {
		return err
	}
	return x.untilShown(name, func(ask func(string) bool) error { return x.vaultReleaseShown(ctx, v, name, ask) })
}

func (x *device) vaultReleaseShown(ctx context.Context, v logs.ID, name string, ask func(string) bool) error {
	r, err := x.eng.ReleasableVault(ctx, v)
	if err != nil {
		return err
	}
	ids := r.Accounts()
	if len(ids) == 0 {
		fmt.Fprintf(x.e.stdout, "Nothing in %s waits for an account that cannot anchor.\n", name)
		return nil
	}
	if len(r.Objects) > 0 {
		fmt.Fprintf(x.e.stdout, "These entries of %s were signed with an identity their account has replaced since, "+
			"and that account is no longer admin of the vault:\n", name)
		for _, o := range r.Objects {
			fmt.Fprintf(x.e.stdout, "  seq %-4d %-14s by %s\n", o.Seq, o.Type, x.personName(o.Account))
		}
	}
	if len(r.Heads) > 0 {
		fmt.Fprintf(x.e.stdout, "These changes to %s were written with an identity their author has replaced since, "+
			"and the author can no longer write in the vault:\n", name)
		for _, h := range r.Heads {
			fmt.Fprintf(x.e.stdout, "  change %-4d by %s\n", h.Seq, x.personName(h.Account))
		}
	}
	var names []string
	for _, id := range ids {
		names = append(names, x.personName(id))
	}
	fmt.Fprintf(x.e.stdout, "Last change to the vault: %s. New to this device: %d.\n", headLabel(r.Mark.Head), r.New)
	fmt.Fprintf(x.e.stdout, "The release covers this list and nothing else: it names this last change. Older "+
		"changes signed for these accounts that turn up later are refused.\n")
	if !ask(fmt.Sprintf("Accept them and release %s (ask them whether they made these changes)? [y/N] ",
		strings.Join(names, ", "))) {
		return sync.ErrDeclined
	}
	err = x.layer().ReleaseVault(ctx, v, r)
	if err != nil && !errors.Is(err, logs.ErrAnchorPending) {
		return err
	}
	fmt.Fprintf(x.e.stdout, "Released %s in %s.\n", strings.Join(names, ", "), name)
	if err != nil {
		fmtNotice(x.e, fmt.Sprintf("vault %s still waits for the anchor of an admin: %s", name, describe(err)))
	}
	return nil
}

// releaseTarget resolves the vault of 'vault release': by name as every command does, else by an id prefix of at
// least 8 digits among the vaults the server lists for the account. A shared vault whose log or heads wait for an
// anchor cannot be synced, so it is neither among the usable shared vaults nor known by its name.
func (x *device) releaseTarget(ctx context.Context, name string) (logs.ID, error) {
	v, err := x.resolveVault(name)
	if !errors.Is(err, sync.ErrNotFound) || len(name) < 8 {
		return v, err
	}
	ids, lerr := x.sharedVaults(ctx)
	if lerr != nil {
		return logs.ID{}, lerr
	}
	for _, id := range ids {
		if strings.HasPrefix(id.String(), name) {
			return id, nil
		}
	}
	return logs.ID{}, err
}

func checkLocalName(name string) error {
	if err := machine.CheckName(name); err != nil {
		return usageErr("invalid name %q (1–64 characters, no spaces, '/' or '@')", name)
	}
	return nil
}

func (x *device) orgCreate(ctx context.Context, name string) error {
	if err := x.writable(); err != nil {
		return err
	}
	if err := checkLocalName(name); err != nil {
		return err
	}
	if _, err := x.resolveOrg(name); err == nil {
		return cliError("an org named " + name + " exists")
	}
	ref, err := x.eng.CreateOrg(ctx, x.d)
	if err != nil {
		return err
	}
	if err := x.addRecord(ctx, orgTag, name, orgFields(ref)); err != nil {
		return err
	}
	fmt.Fprintf(x.e.stdout, "Created org %s (%s). Invite members with: symbolon org invite %s\n", name, shortID(ref.Org), name)
	return nil
}

func (x *device) orgInvite(ctx context.Context, name string) error {
	if err := x.writable(); err != nil {
		return err
	}
	org, err := x.resolveOrg(name)
	if err != nil {
		return err
	}
	inv, err := x.eng.Invite(ctx, org)
	if err != nil {
		return err
	}
	fmt.Fprintf(x.e.stdout, "Hand this invitation to the new member over a channel you trust (valid 7 days, once):\n  %s\n"+
		"They run 'symbolon org join <invitation>'; then admit them with 'symbolon org admit %s'.\n", inv, name)
	return nil
}

func (x *device) orgJoin(ctx context.Context, token, name string) error {
	inv, err := sync.ParseInvitation(token)
	if err != nil {
		return usageErr("not an invitation (symbolon-org:…)")
	}
	if name == "" {
		name = "org-" + shortID(inv.Org.Org)
	}
	if err := checkLocalName(name); err != nil {
		return err
	}
	if err := x.eng.JoinOrg(ctx, inv); err != nil {
		return err
	}
	o, _ := x.eng.Org(inv.Org.Org)
	if err := x.addRecord(ctx, orgTag, name, orgFields(inv.Org)); err != nil {
		return err
	}
	pin, _ := x.eng.Pin(o.Owner().Account)
	fmt.Fprintf(x.e.stdout, "Joined org %s. An admin still has to admit you. The owner:\n", name)
	x.printSafety(shortID(o.Owner().Account), pin)
	return nil
}

// orgAdmit admits every account that redeemed an invitation, one by one, after showing its safety number.
func (x *device) orgAdmit(ctx context.Context, name string) error {
	if err := x.writable(); err != nil {
		return err
	}
	org, err := x.resolveOrg(name)
	if err != nil {
		return err
	}
	if _, err := x.eng.SyncOrg(ctx, org); err != nil {
		return err
	}
	waiting, err := x.eng.Waiting(ctx, org)
	if err != nil {
		return err
	}
	if len(waiting) == 0 {
		fmt.Fprintln(x.e.stdout, "Nobody is waiting to be admitted.")
		return nil
	}
	for _, id := range waiting {
		pin, err := x.eng.Contact(ctx, id)
		if errors.Is(err, sync.ErrNotFound) {
			fmt.Fprintf(x.e.stdout, "%s redeemed an invitation but is no longer visible (removed); skipped.\n", shortID(id))
			continue
		}
		if err != nil {
			return x.keyChange(ctx, id, err)
		}
		x.printSafety(x.accountName(id), pin)
		if !yes(x.e, "Admit this account (compare the safety number with the invitee first)? [y/N] ") {
			continue
		}
		if err := x.eng.AddMember(ctx, x.d, org, id); err != nil {
			return err
		}
		fmt.Fprintf(x.e.stdout, "Admitted %s.\n", shortID(id))
	}
	return nil
}

func (x *device) orgMembers(ctx context.Context, name string) error {
	org, err := x.resolveOrg(name)
	if err != nil {
		return err
	}
	o, err := x.eng.SyncOrg(ctx, org)
	if err != nil {
		return err
	}
	for _, m := range o.Members() {
		pin, _ := x.eng.Pin(m.Ref.Account)
		state := pin.State
		if m.Ref.Account == x.d.Log().Account() {
			state = "me"
		}
		fmt.Fprintf(x.e.stdout, "%-24s %-7s %-8s %s\n", x.accountName(m.Ref.Account), m.RoleAt(o.Head().Seq), state,
			x.deviceSummary(ctx, m.Ref.Account))
	}
	gs, _ := x.records(groupTag)
	for _, g := range o.Groups() {
		gname := shortID(g.ID)
		for _, r := range gs {
			if id, ok := idField(r, groupLabel); ok && id == g.ID {
				gname = oneLine(r.name)
			}
		}
		var ms []string
		for _, m := range g.Members {
			ms = append(ms, x.accountName(m))
		}
		fmt.Fprintf(x.e.stdout, "group %s: %s\n", gname, strings.Join(ms, ", "))
	}
	if waiting, err := x.eng.Waiting(ctx, org); err == nil && len(waiting) > 0 {
		fmt.Fprintf(x.e.stdout, "%d account(s) waiting: symbolon org admit %s\n", len(waiting), name)
	}
	return nil
}

func (x *device) orgRemove(ctx context.Context, name, who string) error {
	if err := x.writable(); err != nil {
		return err
	}
	org, err := x.resolveOrg(name)
	if err != nil {
		return err
	}
	id, err := x.resolveAccount(ctx, who)
	if err != nil {
		return err
	}
	q, err := x.eng.RemoveMember(ctx, x.d, org, id)
	if err != nil {
		return err
	}
	x.reportQuorum(name, q, fmt.Sprintf("Removed %s from %s. Their vault access stays until each vault admin unshares "+
		"(OL-5; symbolon org offboard does both).", who, name))
	return nil
}

// cmdGroup sets the members (and managers) of a group of an org: group set <org> <group> <member>... [--managers
// <member>,...]. Without --managers an existing group keeps its managers, so that a manager can change the members
// (OL-3); a new group has none.
func cmdGroup(ctx context.Context, e *env, args []string) error {
	const use = "set <org> <group> <member>... [--managers <member>,...]"
	fs := flags(e, "group", use)
	mgrs := fs.String("managers", "", "comma-separated members who may change the group's members (owners and admins only)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) < 3 || pos[0] != "set" {
		return usageErr("group %s", use)
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	if err := x.writable(); err != nil {
		return err
	}
	if err := checkLocalName(pos[2]); err != nil {
		return err
	}
	org, err := x.resolveOrg(pos[1])
	if err != nil {
		return err
	}
	if _, err := x.eng.SyncOrg(ctx, org); err != nil {
		return err
	}
	group, known, err := x.groupID(org, pos[2])
	if err != nil {
		return err
	}
	members, err := x.members(ctx, pos[3:])
	if err != nil {
		return err
	}
	managers, err := x.managers(ctx, org, group, *mgrs)
	if err != nil {
		return err
	}
	if err := x.eng.SetGroup(ctx, x.d, org, group, members, managers); err != nil {
		return err
	}
	if !known {
		if err := x.addRecord(ctx, groupTag, pos[2], map[string]string{orgLabel: org.String(),
			groupLabel: group.String()}); err != nil {
			return err
		}
	}
	fmt.Fprintf(x.e.stdout, "Group %s of %s has %d member(s).\n", pos[2], pos[1], len(members))
	return nil
}

// members resolves member names.
func (x *device) members(ctx context.Context, names []string) ([]logs.ID, error) {
	out := []logs.ID{}
	for _, who := range names {
		if who == "" {
			continue
		}
		id, err := x.member(ctx, who)
		if err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, nil
}

// managers returns the managers of a group: the comma-separated names given, or those of the group in the synced
// org log if none are given (none for a new group).
func (x *device) managers(ctx context.Context, org, group logs.ID, given string) ([]logs.ID, error) {
	if given != "" {
		return x.members(ctx, strings.Split(given, ","))
	}
	o, err := x.eng.SyncOrg(ctx, org)
	if err != nil {
		return nil, err
	}
	if g, ok := o.Group(group); ok {
		return g.Managers, nil
	}
	return []logs.ID{}, nil
}

// member resolves a member name ("me" is the own account).
func (x *device) member(ctx context.Context, who string) (logs.ID, error) {
	if who == "me" {
		return x.d.Log().Account(), nil
	}
	return x.resolveAccount(ctx, who)
}

// groupID returns the id of a group of an org by its local name, or by an id prefix of a group of the org log as
// synced last ('org members' shows groups without a local name so), or a fresh id.
func (x *device) groupID(org logs.ID, name string) (logs.ID, bool, error) {
	rs, err := x.records(groupTag)
	if err != nil {
		return logs.ID{}, false, err
	}
	for _, r := range rs {
		oid, ok1 := idField(r, orgLabel)
		gid, ok2 := idField(r, groupLabel)
		if ok1 && ok2 && oid == org && r.name == name {
			return gid, true, nil
		}
	}
	if o, ok := x.eng.Org(org); ok {
		for _, g := range o.Groups() {
			if prefixOf(g.ID, name) {
				return g.ID, true, nil // a group without a local name, by the id prefix 'org members' shows
			}
		}
	}
	return logs.NewID(), false, nil
}

// target is what share and unshare act on: one account, or a group of an org.
type target struct {
	account     logs.ID
	org, group  logs.ID
	isGroup     bool
	description string
}

// parseTarget reads --with: "<org>/<group>" names a group, anything else a contact or handle.
func (x *device) parseTarget(ctx context.Context, with string) (target, error) {
	orgName, groupName, isGroup := strings.Cut(with, "/")
	if !isGroup {
		id, err := x.resolveAccount(ctx, with)
		return target{account: id, description: with}, err
	}
	org, err := x.resolveOrg(orgName)
	if err != nil {
		return target{}, err
	}
	group, known, err := x.groupID(org, groupName)
	if err != nil {
		return target{}, err
	}
	if !known {
		return target{}, fmt.Errorf("%w: no group %q in %s", sync.ErrNotFound, groupName, orgName)
	}
	return target{org: org, group: group, isGroup: true, description: with}, nil
}

func parseRole(s string) (logs.Role, error) {
	switch r := logs.Role(s); r { //nolint:exhaustive // RoleNone is refused after the switch
	case logs.RoleRead, logs.RoleWrite, logs.RoleAdmin:
		return r, nil
	}
	return "", usageErr("role must be read, write or admin")
}

// cmdShare grants a vault to a contact or a group (05 §8).
func cmdShare(ctx context.Context, e *env, args []string) error {
	return shareCmd(ctx, e, "share", args)
}

// shareCmd grants a vault to a contact or a group (05 §8), to a contact optionally until a time (15 TG-1); it is
// 'share' and 'vault grant'.
func shareCmd(ctx context.Context, e *env, name string, args []string) error {
	use := name + " <vault> --with <contact | org/group> [--role read|write|admin] [--until D]"
	fs := flags(e, name, "<vault> --with <contact | org/group> [--role read|write|admin] [--until D]")
	with := fs.String("with", "", "contact name or handle, or org/group")
	roleFlag := fs.String("role", "read", "read, write or admin")
	untilFlag := fs.String("until", "", "a temporary grant until this time or for this long (8h, 3d; a contact only)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || *with == "" {
		return usageErr("%s", use)
	}
	role, err := parseRole(*roleFlag)
	if err != nil {
		return err
	}
	until := uint64(0)
	if *untilFlag != "" {
		if role == logs.RoleAdmin {
			return usageErr("a temporary grant is read or write, never admin (spec/15 TG-1)")
		}
		if until, err = parseUntil(*untilFlag, e.clock()); err != nil {
			return err
		}
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	if err := x.writable(); err != nil {
		return err
	}
	v, err := x.shareableVault(pos[0])
	if err != nil {
		return err
	}
	tg, err := x.parseTarget(ctx, *with)
	if err != nil {
		return err
	}
	if tg.isGroup {
		if until != 0 {
			return usageErr("--until grants to one contact, not to a group")
		}
		granted, err := x.eng.GrantGroup(ctx, x.d, v, tg.org, tg.group, role)
		if err != nil {
			return err
		}
		fmt.Fprintf(x.e.stdout, "Shared %s with %d member(s) of %s (%s).\n", pos[0], len(granted), tg.description, role)
		return nil
	}
	if r, _ := x.eng.VaultLog(v).RoleAt(tg.account, x.eng.VaultLog(v).Head()); r != logs.RoleNone {
		// VL-3: an active principal is not granted twice; a role change (set-role) is not offered by the CLI.
		return cliError(fmt.Sprintf("%s already holds %s in %s; to change the role, unshare (which rotates the "+
			"vault key) and share again", *with, r, pos[0]))
	}
	if err := x.eng.Grant(ctx, x.d, v, []sync.Share{{Account: tg.account, Role: role, Until: until}}); err != nil {
		return x.keyChange(ctx, tg.account, err)
	}
	if err := x.rememberContact(ctx, *with, tg.account); err != nil {
		return err
	}
	pin, _ := x.eng.Pin(tg.account)
	fmt.Fprintf(x.e.stdout, "Shared %s with %s (%s%s).\n", pos[0], *with, role, untilNote(until))
	if pin.State != sync.PinVerified {
		fmt.Fprintf(x.e.stdout, "%s is not verified yet: compare safety numbers (symbolon contact add %s).\n", *with, *with)
	}
	return nil
}

// shareableVault resolves a vault that may be shared: not the personal vault (VL-2).
func (x *device) shareableVault(name string) (logs.ID, error) {
	if name == "" || name == personalArg {
		return logs.ID{}, usageErr("the personal vault cannot be shared (VL-2); create a vault: symbolon vault create --shared <name>")
	}
	return x.resolveVault(name)
}

// cmdUnshare revokes a contact or the members of a group from a vault and rotates its key (05 §9), then lists the
// items the removed members could read.
func cmdUnshare(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "unshare", "<vault> --with <contact | org/group>")
	with := fs.String("with", "", "contact name or handle, or org/group")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || *with == "" {
		return usageErr("unshare <vault> --with <contact | org/group>")
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	if err := x.writable(); err != nil {
		return err
	}
	v, err := x.removalTarget(ctx, pos[0])
	if err != nil {
		return err
	}
	tg, err := x.parseTarget(ctx, *with)
	if err != nil {
		return err
	}
	principals, err := x.revokeTargets(ctx, v, tg)
	if err != nil {
		return err
	}
	changed, err := x.revoke(ctx, v, principals)
	if err != nil {
		return err
	}
	fmt.Fprintf(x.e.stdout, "Removed %s from %s; the vault key was rotated. New items are out of their reach.\n",
		tg.description, pos[0])
	var lines []string
	for _, id := range changed {
		rev, err := x.eng.Open(v, logs.ID(id))
		if err != nil {
			continue
		}
		p, err := rev.Plain()
		if err != nil {
			continue // outside the schema (IT-13, another client's item): nothing to name
		}
		if p.IsTombstone() || isDirectory(p) {
			continue
		}
		lines = append(lines, rotationLine(p))
	}
	if len(lines) > 0 {
		slices.Sort(lines)
		fmt.Fprintln(x.e.stdout, "They could read these items; change the secrets in them:")
		for _, l := range lines {
			fmt.Fprintf(x.e.stdout, "  %s\n", l)
		}
	}
	return nil
}

// rotationLine is the entry of an item in the rotation list after a revocation (konzept 7.4). An SSH key is named
// with its type and fingerprint and the authorized_keys line to remove (spec/09 SA-17): a revocation does not
// invalidate a copy of the key, only a new key and removing the old one from every authorized_keys does.
func rotationLine(p *items.Plain) string {
	if p.Type != items.TypeSSHKey {
		return p.Title
	}
	key, fp, line := sshIdentity(p)
	return fmt.Sprintf("%s: SSH key %s %s; replace it (symbolon ssh-key generate) and remove this line from "+
		"authorized_keys on every host and account that accepts it:\n      %s", p.Title, key, fp, line)
}

// sshIdentity returns key type, fingerprint and authorized_keys line of an ssh-key item. The key is derived from
// the private key (SA-5) also for an item in the trash; for a key whose passphrase is not stored it comes from the
// public key field, which is then marked as not checked. An item without a readable key yields placeholders.
func sshIdentity(p *items.Plain) (string, string, string) {
	q := *p
	q.Trashed = 0
	if k, err := q.SSHKey(); err == nil {
		return k.Key.Type(), k.Key.Fingerprint(), k.Key.AuthorizedKey(k.Comment)
	}
	pub := fieldValueOf(p, items.KindSSHPublicKey)
	blob, _, err := crypto.ParseSSHAuthorizedKey(pub)
	if err != nil {
		return "(unreadable)", "(fingerprint unknown)", "(no public key; look for the key on your hosts)"
	}
	fp, err := crypto.SSHFingerprint(blob)
	invariant(err) // ParseSSHAuthorizedKey accepted the same blob
	typ, _, _ := strings.Cut(pub, " ")
	return typ, fp + " (from the public key field, not checked against the private key)", pub
}

// revokeTargets returns the active principals of a vault that a target names.
func (x *device) revokeTargets(ctx context.Context, v logs.ID, tg target) ([]logs.ID, error) {
	if _, err := x.eng.LoadVaultKeys(ctx, x.d, v); err != nil {
		return nil, err
	}
	vl := x.eng.VaultLog(v)
	active := func(id logs.ID) bool {
		r, err := vl.RoleAt(id, vl.Head())
		if err != nil {
			return false
		}
		return r != logs.RoleNone
	}
	ids := []logs.ID{tg.account}
	if tg.isGroup {
		o, err := x.eng.SyncOrg(ctx, tg.org)
		if err != nil {
			return nil, err
		}
		g, ok := o.Group(tg.group)
		if !ok {
			return nil, fmt.Errorf("%w: group %s", sync.ErrNotFound, tg.description)
		}
		ids = g.Members
	}
	var out []logs.ID
	for _, id := range ids {
		if id != x.d.Log().Account() && active(id) {
			out = append(out, id)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: %s has no access to this vault", sync.ErrNotFound, tg.description)
	}
	return out, nil
}

// sharedVaults returns the vaults the server lists for the account that are neither the personal vault nor in
// the own directory (a hint: shared vaults are used only if their validated log grants the account).
func (x *device) sharedVaults(ctx context.Context) ([]logs.ID, error) {
	list, err := x.conn.ListVaults(ctx)
	if err != nil {
		return nil, err
	}
	dir, err := x.directory()
	if err != nil {
		return nil, err
	}
	var out []logs.ID
	for _, m := range list {
		if m.ID == x.personal() || slices.ContainsFunc(dir, func(v vaultRef) bool { return v.id == m.ID }) {
			continue
		}
		out = append(out, m.ID)
	}
	return out, nil
}

// vaultTitle returns the name a shared vault carries in its name record, if any.
func (x *device) vaultTitle(v logs.ID) (string, bool) {
	es, err := x.entries(v)
	if err != nil {
		return "", false
	}
	for _, en := range es {
		if hasTag(en.plain, vaultNameTag) {
			return en.plain.Title, true
		}
	}
	return "", false
}
