package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Team commands (spec/13, AP 3.5): quorum proposals through the relay, the org policy and its enforcement, the admin
// views and offboarding.

// offboardTag marks the records of an offboarding in the personal vault (13 OB-2).
const offboardTag = "symbolon:offboarding"

// Field labels of an offboarding record.
const (
	memberLabel   = "member-id"
	vaultLabel    = "vault-id"
	rotationLabel = "rotation"
)

// reportQuorum prints the outcome of a quorum change: done when it was appended, otherwise the proposal to approve.
func (x *device) reportQuorum(org string, q sync.QuorumOutcome, done string) {
	if q.Appended {
		fmt.Fprintln(x.e.stdout, done)
		return
	}
	fmt.Fprintf(x.e.stdout, "Proposal %s created: %d of %d approvals (threshold). Other owners and admins approve it "+
		"with: symbolon org approve %s %s\n", shortID(q.Proposal), q.Approvals, q.Threshold, org, shortID(q.Proposal))
}

// orgTeam runs the team subcommands of 'org'.
func (x *device) orgTeam(ctx context.Context, pos []string, cancel bool, use string) error {
	switch {
	case pos[0] == "propose" && len(pos) >= 4:
		return x.orgPropose(ctx, pos[1], pos[2], pos[3:])
	case pos[0] == "proposals" && len(pos) == 2:
		return x.orgProposals(ctx, pos[1])
	case pos[0] == "approve" && len(pos) == 3:
		return x.orgApprove(ctx, pos[1], pos[2])
	case pos[0] == "withdraw" && len(pos) == 3:
		return x.orgWithdraw(ctx, pos[1], pos[2], cancel)
	case pos[0] == "policy" && len(pos) == 2:
		return x.orgPolicy(ctx, pos[1])
	case pos[0] == "invitations" && len(pos) == 2:
		return x.orgInvitations(ctx, pos[1])
	case pos[0] == "access" && len(pos) == 2:
		return x.orgAccess(ctx, pos[1])
	case pos[0] == "reconcile" && len(pos) == 2:
		return x.orgReconcile(ctx, pos[1])
	case pos[0] == "offboard" && len(pos) == 3:
		return x.orgOffboard(ctx, pos[1], pos[2])
	}
	return usageErr("org %s", use)
}

// syncedOrg resolves an org by its local name and syncs its log.
func (x *device) syncedOrg(ctx context.Context, name string) (logs.ID, *logs.OrgLog, error) {
	org, err := x.resolveOrg(name)
	if err != nil {
		return logs.ID{}, nil, err
	}
	o, err := x.eng.SyncOrg(ctx, org)
	return org, o, err
}

// orgPropose proposes a new threshold or policy (quorum changes, 13 QR-3): threshold N, or policy key=value...
// starting from the current policy.
func (x *device) orgPropose(ctx context.Context, name, what string, args []string) error {
	if err := x.writable(); err != nil {
		return err
	}
	org, o, err := x.syncedOrg(ctx, name)
	if err != nil {
		return err
	}
	switch what {
	case "threshold":
		return x.proposeThreshold(ctx, name, org, args)
	case "policy":
		return x.proposePolicy(ctx, name, org, o.Policy(), args)
	}
	return usageErr("org propose <org> threshold <n> | policy <key>=<value>...")
}

func (x *device) proposeThreshold(ctx context.Context, name string, org logs.ID, args []string) error {
	if len(args) != 1 {
		return usageErr("org propose <org> threshold <n>")
	}
	n, err := strconv.ParseUint(args[0], 10, 64)
	if err != nil {
		return usageErr("the threshold is a number")
	}
	if !yes(x.e, fmt.Sprintf("Propose threshold %d for %s (quorum change)? [y/N] ", n, name)) {
		return sync.ErrDeclined
	}
	q, err := x.eng.SetThreshold(ctx, x.d, org, n)
	if err != nil {
		return err
	}
	x.reportQuorum(name, q, fmt.Sprintf("The threshold of %s is now %d.", name, n))
	return nil
}

// policyKinds are the value kinds of the policy keys of v1 (13 PO-2).
var policyKinds = map[string]string{
	logs.PolicyShareLinks: "text", logs.PolicyShareLinkMaxDays: "uint", logs.PolicyShareLinkMaxViews: "uint",
	logs.PolicyMinClient: "uint", logs.PolicyDeviceStorage: "text", logs.PolicySSHConfirm: "bool",
	logs.PolicyBreachCheck: "bool", logs.PolicyExport: "bool", logs.PolicyAdminAccess: "bool",
}

// policyValue encodes the value of a policy key given on the command line.
func policyValue(key, value string) ([]byte, error) {
	var v any
	switch policyKinds[key] {
	case "text":
		v = value
	case "uint":
		n, err := strconv.ParseUint(value, 10, 64)
		if err != nil {
			return nil, usageErr("%s takes a number", key)
		}
		v = n
	case "bool":
		b, err := strconv.ParseBool(value)
		if err != nil {
			return nil, usageErr("%s takes true or false", key)
		}
		v = b
	default:
		return nil, usageErr("unknown policy key %q", key)
	}
	return cbor.Marshal(v)
}

// proposePolicy builds the new policy from the current one and the changes, shows it and proposes it.
func (x *device) proposePolicy(ctx context.Context, name string, org logs.ID, cur *logs.Policy, args []string) error {
	if err := cur.Supported(); err != nil {
		return err // a policy this client does not fully know is not rewritten by it (PO-4)
	}
	body := cur.Body()
	for _, kv := range args {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return usageErr("policy changes are key=value")
		}
		b, err := policyValue(k, v)
		if k == logs.PolicyIdP {
			b, err = idpPolicyValue(v) // spec/24 IP-4 (idp_cmds.go)
		}
		if err != nil {
			return err
		}
		body.Policy[k] = b
		if b == nil {
			delete(body.Policy, k) // idp=none: no IdP requirement
		}
	}
	raw, _ := cbor.Marshal(body) // a map of encoded values
	p, err := logs.DecodePolicy(raw)
	if err != nil {
		return usageErr("invalid policy value (13 PO-2): %s", describe(err))
	}
	fmt.Fprintf(x.e.stdout, "New policy of %s:\n", name)
	x.printPolicy(p)
	if !yes(x.e, "Propose this policy (quorum change)? [y/N] ") {
		return sync.ErrDeclined
	}
	q, err := x.eng.SetPolicy(ctx, x.d, org, p)
	if err != nil {
		return err
	}
	x.reportQuorum(name, q, fmt.Sprintf("The policy of %s is set.", name))
	if q.Appended {
		x.idpFollowup(ctx, org) // spec/24 IP-15
	}
	return nil
}

// printPolicy prints every key of a policy and the unknown ones.
func (x *device) printPolicy(p *logs.Policy) {
	fmt.Fprintf(x.e.stdout, "  %s = %s\n  %s = %d\n  %s = %d\n  %s = %d\n  %s = %s\n  %s = %t\n  %s = %t\n  %s = %t\n  %s = %t\n",
		logs.PolicyShareLinks, p.ShareLinks, logs.PolicyShareLinkMaxDays, p.ShareLinkMaxDays,
		logs.PolicyShareLinkMaxViews, p.ShareLinkMaxViews, logs.PolicyMinClient, p.MinClient,
		logs.PolicyDeviceStorage, p.DeviceStorage, logs.PolicySSHConfirm, p.SSHConfirm,
		logs.PolicyBreachCheck, p.BreachCheck, logs.PolicyExport, p.Export, logs.PolicyAdminAccess, p.AdminAccess)
	x.printIdP(p)
	for _, k := range p.Unknown {
		fmt.Fprintf(x.e.stdout, "  %s = (not known to this version)\n", k)
	}
}

// orgPolicy shows the threshold and the policy of an org (13 AV-4, PO-9).
func (x *device) orgPolicy(ctx context.Context, name string) error {
	_, o, err := x.syncedOrg(ctx, name)
	if err != nil {
		return err
	}
	admins := 0
	for _, m := range o.Members() {
		if adminOrOwner(m.RoleAt(o.Head().Seq)) {
			admins++
		}
	}
	fmt.Fprintf(x.e.stdout, "Quorum of %s: %d of %d owners and admins.\nPolicy:\n", name, o.Threshold(), admins)
	p := o.Policy()
	x.printPolicy(p)
	if p.AdminAccess {
		fmt.Fprintln(x.e.stdout, "The org's owners and admins can read every vault of the org (admin_access).")
	}
	if err := p.Supported(); err != nil {
		fmt.Fprintf(x.e.stdout, "This version does not support the policy (%s): the org's vaults are not used until you "+
			"update Symbolon.\n", describe(err))
	}
	return nil
}

func adminOrOwner(r logs.OrgRole) bool {
	switch r {
	case logs.OrgOwner, logs.OrgAdmin:
		return true
	default:
		return false
	}
}

// describeProposal describes the change of a proposal (QU-4: the decoded change is shown before signing). A body
// that does not decode shows as its type (the proposal is then invalid anyway).
func (x *device) describeProposal(p *logs.Proposal) string {
	switch p.Type {
	case logs.TypeSetRole:
		var b logs.OrgSetRoleBody
		_ = cbor.Unmarshal(p.Body, &b)
		return fmt.Sprintf("set the role of %s to %s", x.accountName(b.Member), b.Role)
	case logs.TypeRemoveMember:
		var b logs.RemoveMemberBody
		_ = cbor.Unmarshal(p.Body, &b)
		return "remove the owner or admin " + x.accountName(b.Member)
	case logs.TypeAddMember:
		var b logs.AddMemberBody
		_ = cbor.Unmarshal(p.Body, &b)
		return fmt.Sprintf("add %s as %s", x.accountName(b.Member.Account), b.Role)
	case logs.TypeSetThreshold:
		var b logs.SetThresholdBody
		_ = cbor.Unmarshal(p.Body, &b)
		return fmt.Sprintf("set the threshold to %d", b.Threshold)
	case logs.TypeSetPolicy:
		pol, err := logs.DecodePolicy(p.Body)
		if err != nil {
			return "set an invalid policy"
		}
		return "set the policy: " + policyLine(pol)
	}
	return p.Type
}

// policyLine is the policy on one line.
func policyLine(p *logs.Policy) string {
	s := fmt.Sprintf("share_links=%s share_link_max_days=%d share_link_max_views=%d min_client=%d device_storage=%s "+
		"ssh_confirm=%t breach_check=%t export=%t admin_access=%t", p.ShareLinks, p.ShareLinkMaxDays,
		p.ShareLinkMaxViews, p.MinClient, p.DeviceStorage, p.SSHConfirm, p.BreachCheck, p.Export, p.AdminAccess)
	for _, k := range p.Unknown {
		s += " " + k + "=?"
	}
	return s
}

// orgProposals lists the relayed proposals of an org as this client checked them (13 QR-4, AV-3).
func (x *device) orgProposals(ctx context.Context, name string) error {
	org, err := x.resolveOrg(name)
	if err != nil {
		return err
	}
	vs, err := x.eng.Proposals(ctx, org)
	if err != nil {
		return err
	}
	if len(vs) == 0 {
		fmt.Fprintln(x.e.stdout, "No proposals.")
		return nil
	}
	for _, v := range vs {
		fmt.Fprintln(x.e.stdout, x.proposalLine(v))
	}
	return nil
}

// proposalLine describes one relayed proposal.
func (x *device) proposalLine(v sync.ProposalView) string {
	line := fmt.Sprintf("%s  %-8s %d/%d", shortID(v.ID), v.Status, len(v.Approvers), v.Threshold)
	if v.Proposal != nil {
		line += "  " + x.describeProposal(v.Proposal)
		line += "  expires " + time.Unix(int64(min(v.Proposal.Expiry, maxUnixSeconds)), 0).UTC().Format(time.RFC3339) //nolint:gosec // G115: capped
	}
	if len(v.Approvers) > 0 {
		var names []string
		for _, a := range v.Approvers {
			names = append(names, x.accountName(a))
		}
		line += "  approved by " + strings.Join(names, ", ")
	}
	if v.Forged > 0 {
		line += fmt.Sprintf("  (%d approval(s) did not verify and are ignored)", v.Forged)
	}
	return line
}

// maxUnixSeconds caps an untrusted expiry for display.
const maxUnixSeconds = 1 << 40

// findProposal finds a relayed proposal by an id prefix.
func (x *device) findProposal(ctx context.Context, org logs.ID, prefix string) (sync.ProposalView, error) {
	vs, err := x.eng.Proposals(ctx, org)
	if err != nil {
		return sync.ProposalView{}, err
	}
	var found []sync.ProposalView
	for _, v := range vs {
		if strings.HasPrefix(v.ID.String(), strings.ToLower(prefix)) {
			found = append(found, v)
		}
	}
	if len(found) != 1 {
		return sync.ProposalView{}, fmt.Errorf("%w: %d proposals match %q (symbolon org proposals)", sync.ErrNotFound,
			len(found), prefix)
	}
	return found[0], nil
}

// orgApprove shows a proposal decoded and approves it after the user confirmed (QU-4, 13 QR-5, QR-6).
func (x *device) orgApprove(ctx context.Context, name, prefix string) error {
	if err := x.writable(); err != nil {
		return err
	}
	org, err := x.resolveOrg(name)
	if err != nil {
		return err
	}
	var v sync.ProposalView
	shown, err := x.guard.Record(func() error {
		var err error
		v, err = x.findProposal(ctx, org, prefix)
		return err
	})
	if err != nil {
		return err
	}
	fmt.Fprintln(x.e.stdout, x.proposalLine(v))
	if v.Status != sync.ProposalOpen {
		return fmt.Errorf("the proposal is %s: %w", v.Status, v.Err)
	}
	if !yes(x.e, "Approve this change (compare it with what the proposer told you)? [y/N] ") {
		return sync.ErrDeclined
	}
	// Sign only the proposal shown: the engine lists the relay again, and a server could swap the change (QU-4).
	var q sync.QuorumOutcome
	err = x.guard.Expect(map[logs.ID][]byte{v.ID: shown[v.ID]}, func() error {
		var err error
		q, err = x.eng.Approve(ctx, x.d, org, v.ID)
		return err
	})
	if err != nil {
		return err
	}
	if q.Appended {
		fmt.Fprintln(x.e.stdout, "Approved; the quorum is complete and the change is in the org log.")
		if v.Proposal.Type == logs.TypeSetPolicy {
			x.idpFollowup(ctx, org) // spec/24 IP-15
		}
		return nil
	}
	fmt.Fprintf(x.e.stdout, "Approved: %d of %d approvals.\n", q.Approvals, q.Threshold)
	return nil
}

// orgWithdraw deletes a relayed proposal; with --cancel also in the org log (13 QR-7).
func (x *device) orgWithdraw(ctx context.Context, name, prefix string, cancel bool) error {
	if err := x.writable(); err != nil {
		return err
	}
	org, err := x.resolveOrg(name)
	if err != nil {
		return err
	}
	v, err := x.findProposal(ctx, org, prefix)
	if err != nil {
		return err
	}
	if err := x.eng.Withdraw(ctx, x.d, org, v.ID, cancel); err != nil {
		return err
	}
	if cancel {
		fmt.Fprintf(x.e.stdout, "Withdrew %s and appended an anchor: approvals of it can no longer take effect.\n",
			shortID(v.ID))
		return nil
	}
	fmt.Fprintf(x.e.stdout, "Withdrew %s. If it had all its approvals, also run with --cancel (13 QR-7).\n", shortID(v.ID))
	return nil
}

// orgInvitations lists open and redeemed invitations (a server hint, 13 AV-2).
func (x *device) orgInvitations(ctx context.Context, name string) error {
	org, o, err := x.syncedOrg(ctx, name)
	if err != nil {
		return err
	}
	invs, err := x.conn.ListOrgInvites(ctx, org)
	if err != nil {
		return err
	}
	if len(invs) == 0 {
		fmt.Fprintln(x.e.stdout, "No invitations.")
		return nil
	}
	for _, inv := range invs {
		state := "open"
		switch {
		case inv.RedeemedBy == (logs.ID{}):
		case member(o, inv.RedeemedBy):
			state = "redeemed by " + x.accountName(inv.RedeemedBy) + ", admitted"
		default:
			state = "redeemed by " + x.accountName(inv.RedeemedBy) + ", waiting: symbolon org admit " + name
		}
		fmt.Fprintf(x.e.stdout, "%s  %s\n", shortID(inv.ID), state)
	}
	return nil
}

// member reports whether an account is a member of the org at its head.
func member(o *logs.OrgLog, account logs.ID) bool {
	r, _ := o.RoleAt(account, o.Head()) // the head is usable
	return r != logs.OrgNone
}

// deviceSummary describes the authorities of an account from its validated log (13 AV-1).
func (x *device) deviceSummary(ctx context.Context, account logs.ID) string {
	l, err := x.eng.AccountLog(ctx, account)
	if err != nil {
		return "devices unknown (" + describe(err) + ")"
	}
	storage := map[string]int{}
	devices, passkeys, codes := 0, 0, 0
	for _, a := range l.Authorities() {
		switch a.Kind {
		case logs.AuthorityDevice:
			devices++
			storage[a.Storage]++
		case logs.AuthorityPasskey:
			passkeys++
		default:
			codes++
		}
	}
	return fmt.Sprintf("%d device(s) (hardware %d, software %d), %d passkey(s), %d recovery code(s)", devices,
		storage[logs.StorageHardware], storage[logs.StorageSoftware], passkeys, codes)
}

// orgVaults returns the org-owned vaults of an org this device has validated: its own and those shared with it.
func (x *device) orgVaults(org logs.ID) ([]logs.ID, error) {
	dir, err := x.directory()
	if err != nil {
		return nil, err
	}
	var out []logs.ID
	for _, v := range append(dirIDs(dir), x.shared...) {
		o := x.eng.VaultLog(v).Owner().Org
		if o == nil {
			continue
		}
		if o.Org == org {
			out = append(out, v)
		}
	}
	return out, nil
}

// orgAccess prints the access matrix of the org vaults this device can validate (13 AV-5).
func (x *device) orgAccess(ctx context.Context, name string) error {
	org, o, err := x.syncedOrg(ctx, name)
	if err != nil {
		return err
	}
	vaults, err := x.orgVaults(org)
	if err != nil {
		return err
	}
	for _, v := range vaults {
		vl := x.eng.VaultLog(v)
		fmt.Fprintf(x.e.stdout, "vault %s (%s)\n", x.vaultName(v), shortID(v))
		for _, p := range vl.Principals() {
			line := fmt.Sprintf("  %-24s %s", x.accountName(p.ID), p.RoleAt(vl.Head().Seq))
			if !member(o, p.ID) {
				line += "  not an org member, still has access (OL-5)"
			}
			fmt.Fprintln(x.e.stdout, line)
		}
	}
	fmt.Fprintln(x.e.stdout, "Org vaults this device cannot read are not listed: the server serves a vault log only to its members.")
	return nil
}

// orgReconcile grants the org's owners and admins every org vault this device administers when the org's policy sets
// admin_access (13 PO-7).
func (x *device) orgReconcile(ctx context.Context, name string) error {
	if err := x.writable(); err != nil {
		return err
	}
	org, _, err := x.syncedOrg(ctx, name)
	if err != nil {
		return err
	}
	vaults, err := x.orgVaults(org)
	if err != nil {
		return err
	}
	n := 0
	for _, v := range vaults {
		granted, err := x.eng.GrantAdmins(ctx, x.d, v)
		if err != nil {
			return fmt.Errorf("vault %s: %w", x.vaultName(v), err)
		}
		for _, a := range granted {
			fmt.Fprintf(x.e.stdout, "Granted %s admin in %s (admin_access).\n", x.accountName(a), x.vaultName(v))
			n++
		}
	}
	fmt.Fprintf(x.e.stdout, "%d grant(s).\n", n)
	return nil
}

// orgOffboard removes a member from the org and from every org vault this device administers, and prints the items
// to rotate (13 OB-1). Every step is derived from the validated logs, so running it again continues (OB-2).
func (x *device) orgOffboard(ctx context.Context, name, who string) error {
	if err := x.writable(); err != nil {
		return err
	}
	org, o, err := x.syncedOrg(ctx, name)
	if err != nil {
		return err
	}
	id, err := x.resolveAccount(ctx, who)
	if err != nil {
		return err
	}
	if id == x.d.Log().Account() {
		return usageErr("you cannot offboard yourself; ask another admin")
	}
	if member(o, id) {
		if !yes(x.e, fmt.Sprintf("Offboard %s from %s: remove from the org, revoke every org vault you administer and "+
			"rotate its key? [y/N] ", who, name)) {
			return sync.ErrDeclined
		}
		q, err := x.eng.RemoveMember(ctx, x.d, org, id)
		if err != nil {
			return err
		}
		x.reportQuorum(name, q, fmt.Sprintf("Removed %s from %s.", who, name))
	}
	if err := x.offboardVaults(ctx, org, id); err != nil {
		return err
	}
	return x.printOffboarding(org, id, who)
}

// offboardVaults revokes the member from every org vault this device administers and records the rotation list. A
// vault from which the member is already revoked gets its list recorded if no record holds it yet (OB-2: a run that
// broke off between the revoke and the record), so the list does not depend on which run revoked.
func (x *device) offboardVaults(ctx context.Context, org, id logs.ID) error {
	vaults, err := x.orgVaults(org)
	if err != nil {
		return err
	}
	done, err := x.offboarded(org, id)
	if err != nil {
		return err
	}
	own := x.d.Log().Account()
	for _, v := range vaults {
		vl := x.eng.VaultLog(v)
		if r, _ := vl.RoleAt(id, vl.Head()); r == logs.RoleNone {
			if err := x.recordRevoked(ctx, org, id, v, done); err != nil {
				return err
			}
			continue
		}
		if r, _ := vl.RoleAt(own, vl.Head()); r != logs.RoleAdmin {
			fmt.Fprintf(x.e.stdout, "%s keeps access to %s until one of its admins (%s) offboards it.\n",
				x.accountName(id), x.vaultName(v), strings.Join(x.vaultAdmins(vl), ", "))
			continue
		}
		changed, err := x.eng.Revoke(ctx, x.d, v, []logs.ID{id})
		if err != nil {
			return fmt.Errorf("vault %s: %w", x.vaultName(v), err)
		}
		fmt.Fprintf(x.e.stdout, "Revoked %s from %s; the vault key was rotated.\n", x.accountName(id), x.vaultName(v))
		if err := x.recordRotation(ctx, org, id, v, changed); err != nil {
			return err
		}
	}
	return nil
}

// recordRevoked records the rotation list of a vault from which the own account revoked the member when no
// offboarding record of this member holds that vault yet (done): the list is derived from the validated log and the
// accepted head, not from whether this run revoked (OB-2; a run that broke off between the revoke and the record).
// It names every item of the accepted head (05 RV-1), as the revoke would have, also items added after the
// revocation (a superset is safe). A vault from which another admin revoked the member is that admin's record.
func (x *device) recordRevoked(ctx context.Context, org, id, v logs.ID, done map[logs.ID]bool) error {
	if done[v] {
		return nil
	}
	if !revokedBy(x.eng.VaultLog(v), id, x.d.Log().Account()) {
		return nil
	}
	var all []items.ID
	for _, t := range x.eng.VaultState(v).Triples() {
		all = append(all, t.Item)
	}
	return x.recordRotation(ctx, org, id, v, all)
}

// revokedBy reports whether the last revoke of principal in a validated vault log was signed by account (vault-log
// entries carry one signer).
func revokedBy(vl *logs.VaultLog, principal, account logs.ID) bool {
	by := false
	for _, e := range vl.Entries() {
		if e.Type != logs.TypeRevoke {
			continue
		}
		var b logs.RevokeBody
		_ = cbor.Unmarshal(e.Body, &b) // validated by the replay (VL-3)
		if b.Principal != principal {
			continue
		}
		by = e.Signers[0].Account == account
	}
	return by
}

// recordRotation stores the rotation list of a vault for an offboarded member in the personal vault (OB-2).
func (x *device) recordRotation(ctx context.Context, org, id, v logs.ID, changed []items.ID) error {
	lines := x.rotationLines(v, changed)
	return x.addRecord(ctx, offboardTag, x.vaultName(v), map[string]string{orgLabel: org.String(),
		memberLabel: id.String(), vaultLabel: v.String(), rotationLabel: strings.Join(lines, "\n")})
}

// offboarded returns the vaults that the offboarding records of the member already hold.
func (x *device) offboarded(org, id logs.ID) (map[logs.ID]bool, error) {
	rs, err := x.records(offboardTag)
	if err != nil {
		return nil, err
	}
	out := map[logs.ID]bool{}
	for _, r := range rs {
		if !x.offboardingOf(r, org, id) {
			continue
		}
		v, _ := idField(r, vaultLabel) // own records carry the field
		out[v] = true
	}
	return out, nil
}

// vaultAdmins names the admins of a vault.
func (x *device) vaultAdmins(vl *logs.VaultLog) []string {
	var out []string
	for _, p := range vl.Principals() {
		if p.RoleAt(vl.Head().Seq) == logs.RoleAdmin {
			out = append(out, x.accountName(p.ID))
		}
	}
	return out
}

// rotationLines are the lines of the rotation list for the items of a vault (05 §9 step 3, SSH keys: 09 SA-17).
func (x *device) rotationLines(v logs.ID, changed []items.ID) []string {
	var lines []string
	for _, id := range changed {
		rev, err := x.eng.Open(v, logs.ID(id))
		if err != nil {
			continue
		}
		p, err := rev.Plain()
		if err != nil {
			continue
		}
		if isDirectory(p) {
			continue
		}
		lines = append(lines, rotationLine(p))
	}
	slices.Sort(lines)
	return lines
}

// printOffboarding prints the rotation list of every vault revoked for the member so far (13 OB-2).
func (x *device) printOffboarding(org, id logs.ID, who string) error {
	rs, err := x.records(offboardTag)
	if err != nil {
		return err
	}
	var lines []string
	for _, r := range rs {
		if !x.offboardingOf(r, org, id) {
			continue
		}
		for _, l := range strings.Split(r.fields[rotationLabel], "\n") {
			if l != "" {
				lines = append(lines, r.name+": "+l)
			}
		}
	}
	if len(lines) == 0 {
		fmt.Fprintf(x.e.stdout, "Nothing to rotate for %s.\n", who)
		return nil
	}
	fmt.Fprintf(x.e.stdout, "%s could read these items; change the secrets in them:\n", who)
	for _, l := range lines {
		fmt.Fprintf(x.e.stdout, "  %s\n", l)
	}
	return nil
}

// offboardingOf reports whether an offboarding record belongs to the org and member (records are the own, so their
// fields are well-formed).
func (x *device) offboardingOf(r record, org, id logs.ID) bool {
	o, _ := idField(r, orgLabel)
	m, _ := idField(r, memberLabel)
	return o == org && m == id
}

// ---- Policy enforcement in the commands (13 PO-6) ----

// policyRefused reports whether an error is a refusal by an org policy (PO-4…PO-6).
func policyRefused(err error) bool {
	if errors.Is(err, logs.ErrUnsupportedPolicy) {
		return true
	}
	if errors.Is(err, sync.ErrIdPLogin) {
		return true // spec/24 IP-14, IP-17
	}
	return errors.Is(err, logs.ErrPolicy)
}

// shareLinkPolicy checks a share link from an item of a vault against the policy of its org (PO-6).
func (x *device) shareLinkPolicy(vault logs.ID, password bool, lifetime, views uint64) error {
	p, err := x.eng.HeldPolicy(vault)
	if err != nil {
		return err
	}
	if p == nil {
		return nil
	}
	if err := p.CheckShareLink(password, lifetime, views); err != nil {
		return fmt.Errorf("%w: share links from this vault: %s, at most %d day(s) and %d view(s)", err, p.ShareLinks,
			p.ShareLinkMaxDays, p.ShareLinkMaxViews)
	}
	return nil
}

// exportBlocked returns why a vault is left out of an export, or "" (PO-6).
func (x *device) exportBlocked(vault logs.ID) string {
	p, err := x.eng.HeldPolicy(vault)
	if err != nil {
		return describe(err)
	}
	if p == nil {
		return ""
	}
	if !p.Export {
		return "the org's policy forbids exporting it"
	}
	return ""
}

// policyNote is the note on the org policy of a vault in vault list (PO-7, PO-9).
func (x *device) policyNote(vault logs.ID) string {
	p, err := x.eng.HeldPolicy(vault)
	if err != nil {
		return "  (not usable: " + describe(err) + ")"
	}
	if p == nil {
		return ""
	}
	if p.AdminAccess {
		return "  (the org's admins can read it)"
	}
	return ""
}
