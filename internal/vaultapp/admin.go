package vaultapp

import (
	"bytes"
	"context"
	"encoding/hex"
	"slices"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Org administration of the desktop app (spec/13 §4, AV-7, OI-111): the orgs the account owns or administers, each
// with its validated quorum and policy, members with their authorities, invitations (a server hint), relayed
// proposals as this client checked them and the access matrix of the org vaults this device validated. The only
// writes are approving and withdrawing a proposal; the UI shows the decoded change and asks first (QU-4).

// Directory records of the CLI in the personal vault that name orgs and contacts (cmd/symbolon share_cmds.go). Names
// are local: the logs carry ids only.
const (
	orgTag       = "symbolon:org"
	contactTag   = "symbolon:contact"
	orgLabel     = "org-id"
	accountLabel = "account-id"
	// maxExpiry caps an untrusted proposal expiry for display (as the CLI).
	maxExpiry = 1 << 40
)

// errProposalChanged: the relay serves another proposal under the id the user approved than the one shown before
// (a server that swaps the change between display and signing, QU-4).
var errProposalChanged error = CodeIntegrity

// OrgSummary is an org the account administers (OrgSummary in types.ts).
type OrgSummary struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	MyRole string `json:"myRole"`
}

// PolicySettings are the keys of an org policy (13 PO-2).
type PolicySettings struct {
	ShareLinks        string `json:"shareLinks"`
	ShareLinkMaxDays  uint64 `json:"shareLinkMaxDays"`
	ShareLinkMaxViews uint64 `json:"shareLinkMaxViews"`
	MinClient         uint64 `json:"minClient"`
	DeviceStorage     string `json:"deviceStorage"`
	SSHConfirm        bool   `json:"sshConfirm"`
	BreachCheck       bool   `json:"breachCheck"`
	Export            bool   `json:"export"`
	AdminAccess       bool   `json:"adminAccess"`
}

// OrgPolicyView is the validated quorum and policy of an org (AV-4).
type OrgPolicyView struct {
	Threshold   uint64         `json:"threshold"`
	Admins      int            `json:"admins"`
	Settings    PolicySettings `json:"settings"`
	Supported   bool           `json:"supported"`
	UnknownKeys []string       `json:"unknownKeys"`
}

// OrgMemberView is a member with its authorities from its validated account log (AV-1).
type OrgMemberView struct {
	AccountID       string `json:"accountId"`
	Name            string `json:"name"`
	Role            string `json:"role"`
	Pin             string `json:"pin"`
	HardwareDevices int    `json:"hardwareDevices"`
	SoftwareDevices int    `json:"softwareDevices"`
	Passkeys        int    `json:"passkeys"`
	RecoveryCodes   int    `json:"recoveryCodes"`
}

// InvitationView is an invitation as the server lists it (a hint, AV-2).
type InvitationView struct {
	ID      string  `json:"id"`
	State   string  `json:"state"`
	Account *string `json:"account"`
}

// ProposalChange is the decoded change of a proposal (QU-4); the fields of other kinds are left out.
type ProposalChange struct {
	Kind      string          `json:"kind"`
	Member    *string         `json:"member,omitempty"`
	Role      *string         `json:"role,omitempty"`
	Threshold *uint64         `json:"threshold,omitempty"`
	Settings  *PolicySettings `json:"settings,omitempty"`
	Type      *string         `json:"type,omitempty"`
}

// ProposalView is a relayed proposal as this client checked it (QR-4, AV-3).
type ProposalView struct {
	ID           string          `json:"id"`
	Status       string          `json:"status"`
	Change       *ProposalChange `json:"change"`
	Approvers    []string        `json:"approvers"`
	Threshold    uint64          `json:"threshold"`
	Forged       int             `json:"forged"`
	ExpiresAt    *string         `json:"expiresAt"`
	ApprovedByMe bool            `json:"approvedByMe"`
}

// AccessPrincipal is one principal of an org vault.
type AccessPrincipal struct {
	Name      string `json:"name"`
	Role      string `json:"role"`
	OrgMember bool   `json:"orgMember"`
}

// VaultAccessView is who holds an org vault this device validated (AV-5).
type VaultAccessView struct {
	VaultID    string            `json:"vaultId"`
	VaultName  string            `json:"vaultName"`
	Principals []AccessPrincipal `json:"principals"`
}

// OrgAdminView is the admin view of one org.
type OrgAdminView struct {
	Org         OrgSummary        `json:"org"`
	Policy      OrgPolicyView     `json:"policy"`
	Members     []OrgMemberView   `json:"members"`
	Invitations []InvitationView  `json:"invitations"`
	Proposals   []ProposalView    `json:"proposals"`
	Access      []VaultAccessView `json:"access"`
}

// ApprovalResult is the outcome of an approval (QR-6).
type ApprovalResult struct {
	Appended  bool   `json:"appended"`
	Approvals int    `json:"approvals"`
	Threshold uint64 `json:"threshold"`
}

// relayGuard is the transport of the engine: the session's connection, with a check of the proposals the relay
// lists during an approval. The engine fetches the relay listing again before it signs; without the check a server
// could serve another change under the id the user approved. record collects the payloads of a listing (the admin
// view the UI shows), expect holds those payloads while an approval runs. Both are set and reset under the app's
// mutex.
type relayGuard struct {
	Conn
	record map[logs.ID][]byte
	expect map[logs.ID][]byte
}

func (g *relayGuard) ListOrgProposals(ctx context.Context, org logs.ID) ([]sync.RelayedProposal, error) {
	list, err := g.Conn.ListOrgProposals(ctx, org)
	if err != nil {
		return nil, err
	}
	for _, r := range list {
		if g.record != nil {
			g.record[r.ID] = slices.Clone(r.Payload)
		}
		want, ok := g.expect[r.ID]
		if !ok {
			continue
		}
		if !bytes.Equal(r.Payload, want) {
			return nil, errProposalChanged
		}
	}
	return list, nil
}

// dirRecord is a directory record of the personal vault: its title and fields by label.
type dirRecord struct {
	name   string
	fields map[string]string
}

// records returns the directory records of the personal vault with a tag.
func (s *session) records(tag string) []dirRecord {
	var out []dirRecord
	for _, e := range s.read(s.personal()) {
		if !hasTag(e.plain, tag) {
			continue
		}
		r := dirRecord{name: e.plain.Title, fields: map[string]string{}}
		for _, f := range e.plain.Fields {
			r.fields[f.Label] = f.Value
		}
		out = append(out, r)
	}
	slices.SortStableFunc(out, func(a, b dirRecord) int { return strings.Compare(a.name, b.name) })
	return out
}

// idOf parses a hex id field of a record.
func (r dirRecord) idOf(label string) (logs.ID, bool) {
	b, err := hex.DecodeString(r.fields[label])
	if err != nil {
		return logs.ID{}, false
	}
	if len(b) != logs.IDSize {
		return logs.ID{}, false
	}
	return logs.ID(b), true
}

// accountName returns the handle of the own account, the contact name of another account or its short id.
func (s *session) accountName(id logs.ID) string {
	if id == s.d.Log().Account() {
		return s.rec.Handle
	}
	for _, r := range s.records(contactTag) {
		aid, _ := r.idOf(accountLabel) // a record without a valid id has the zero id, which no account has
		if aid == id {
			return r.name
		}
	}
	return shortID(id)
}

func shortID(id logs.ID) string { return id.String()[:8] }

// adminOrg is an org the account administers, with its synced log.
type adminOrg struct {
	id   logs.ID
	name string
	log  *logs.OrgLog
	role logs.OrgRole
}

// orgs returns the orgs of the directory in which the own account is owner or admin at the validated head. An org
// that is not pinned, that the server no longer serves or that does not validate is left out (13 AV-7: the screen
// lists what this client validated).
func (s *session) orgs(ctx context.Context) []adminOrg {
	var out []adminOrg
	own := s.d.Log().Account()
	seen := map[logs.ID]bool{}
	for _, r := range s.records(orgTag) {
		id, ok := r.idOf(orgLabel)
		if !ok {
			continue
		}
		if seen[id] {
			continue // a second record of the same org (the first name wins)
		}
		seen[id] = true
		o, err := s.eng.SyncOrg(ctx, id)
		if err != nil {
			continue
		}
		role, _ := o.RoleAt(own, o.Head()) // the head of a synced log is usable
		if !adminRole(role) {
			continue
		}
		out = append(out, adminOrg{id: id, name: r.name, log: o, role: role})
	}
	return out
}

func adminRole(r logs.OrgRole) bool {
	switch r {
	case logs.OrgOwner, logs.OrgAdmin:
		return true
	default:
		return false
	}
}

// listOrgs lists the orgs the account administers.
func (s *session) listOrgs(ctx context.Context) []OrgSummary {
	out := []OrgSummary{}
	for _, o := range s.orgs(ctx) {
		out = append(out, OrgSummary{ID: o.id.String(), Name: o.name, MyRole: string(o.role)})
	}
	return out
}

// org returns an administered org by its id.
func (s *session) org(ctx context.Context, orgID string) (adminOrg, error) {
	id, ok := parseID(orgID)
	if !ok {
		return adminOrg{}, CodeNotFound
	}
	for _, o := range s.orgs(ctx) {
		if o.id == id {
			return o, nil
		}
	}
	return adminOrg{}, CodeNotFound
}

// orgAdmin builds the admin view of an org and records the proposals it shows (approve checks against them).
func (s *session) orgAdmin(ctx context.Context, orgID string) (OrgAdminView, error) {
	o, err := s.org(ctx, orgID)
	if err != nil {
		return OrgAdminView{}, err
	}
	v := OrgAdminView{Org: OrgSummary{ID: o.id.String(), Name: o.name, MyRole: string(o.role)},
		Policy: policyView(o.log), Members: s.members(ctx, o.log), Access: s.access(o)}
	if v.Invitations, err = s.invitations(ctx, o); err != nil {
		return OrgAdminView{}, err
	}
	s.guard.record = map[logs.ID][]byte{}
	vs, err := s.eng.Proposals(ctx, o.id)
	shown := s.guard.record
	s.guard.record = nil
	if err != nil {
		return OrgAdminView{}, err
	}
	s.shown[o.id] = shown
	v.Proposals = []ProposalView{}
	for _, p := range vs {
		v.Proposals = append(v.Proposals, s.proposalView(p))
	}
	return v, nil
}

// policyView describes the quorum and the policy at the head (AV-4).
func policyView(o *logs.OrgLog) OrgPolicyView {
	admins := 0
	for _, m := range o.Members() {
		if adminRole(m.RoleAt(o.Head().Seq)) {
			admins++
		}
	}
	p := o.Policy()
	return OrgPolicyView{Threshold: o.Threshold(), Admins: admins, Settings: settingsOf(p),
		Supported: p.Supported() == nil, UnknownKeys: append([]string{}, p.Unknown...)}
}

func settingsOf(p *logs.Policy) PolicySettings {
	return PolicySettings{ShareLinks: p.ShareLinks, ShareLinkMaxDays: p.ShareLinkMaxDays,
		ShareLinkMaxViews: p.ShareLinkMaxViews, MinClient: p.MinClient, DeviceStorage: p.DeviceStorage,
		SSHConfirm: p.SSHConfirm, BreachCheck: p.BreachCheck, Export: p.Export, AdminAccess: p.AdminAccess}
}

// members lists the members at the head with their pin and, from their validated account logs, the active
// authorities (AV-1). A log that does not validate counts no authorities.
func (s *session) members(ctx context.Context, o *logs.OrgLog) []OrgMemberView {
	out := []OrgMemberView{}
	own := s.d.Log().Account()
	for _, m := range o.Members() {
		id := m.Ref.Account
		v := OrgMemberView{AccountID: id.String(), Name: s.accountName(id), Role: string(m.RoleAt(o.Head().Seq)),
			Pin: pinState(s.eng, id)}
		if id == own {
			v.Pin = "me"
		}
		if l, err := s.eng.AccountLog(ctx, id); err == nil {
			countAuthorities(l.Authorities(), &v)
		}
		out = append(out, v)
	}
	slices.SortFunc(out, func(a, b OrgMemberView) int { return strings.Compare(a.AccountID, b.AccountID) })
	return out
}

// pinState is the pin of an account (PN-1): verified, tofu or seen.
func pinState(eng *sync.Engine, id logs.ID) string {
	p, _ := eng.Pin(id)
	switch p.State {
	case sync.PinVerified, sync.PinTOFU:
		return p.State
	default:
		return "seen"
	}
}

// countAuthorities counts the active authorities of an account log by kind and storage.
func countAuthorities(as []*logs.Authority, v *OrgMemberView) {
	for _, a := range as {
		if a.Removed {
			continue
		}
		switch a.Kind {
		case logs.AuthorityDevice:
			if a.Storage == logs.StorageHardware {
				v.HardwareDevices++
			} else {
				v.SoftwareDevices++
			}
		case logs.AuthorityPasskey:
			v.Passkeys++
		default:
			v.RecoveryCodes++
		}
	}
}

// invitations lists the invitations the server reports (AV-2): open, redeemed and waiting for admission, or admitted.
func (s *session) invitations(ctx context.Context, o adminOrg) ([]InvitationView, error) {
	invs, err := s.conn.ListOrgInvites(ctx, o.id)
	if err != nil {
		return nil, err
	}
	out := []InvitationView{}
	for _, inv := range invs {
		v := InvitationView{ID: inv.ID.String(), State: "open"}
		if inv.RedeemedBy != (logs.ID{}) {
			v.Account = ptr(s.accountName(inv.RedeemedBy))
			v.State = "waiting"
			if r, _ := o.log.RoleAt(inv.RedeemedBy, o.log.Head()); r != logs.OrgNone {
				v.State = "admitted"
			}
		}
		out = append(out, v)
	}
	return out, nil
}

// proposalView describes a checked proposal; names are local names (contacts), never from the relay.
func (s *session) proposalView(p sync.ProposalView) ProposalView {
	v := ProposalView{ID: p.ID.String(), Status: p.Status, Approvers: []string{}, Threshold: p.Threshold,
		Forged: p.Forged}
	own := s.d.Log().Account()
	for _, a := range p.Approvers {
		v.Approvers = append(v.Approvers, s.accountName(a))
		if a == own {
			v.ApprovedByMe = true
		}
	}
	if p.Proposal != nil {
		v.Change = s.change(p.Proposal)
		v.ExpiresAt = ptr(iso(time.Unix(int64(min(p.Proposal.Expiry, maxExpiry)), 0))) //nolint:gosec // G115: capped
	}
	return v
}

// change decodes the change of a proposal (QU-4). A body that does not decode is shown as its type (the proposal is
// invalid then).
func (s *session) change(p *logs.Proposal) *ProposalChange {
	c := &ProposalChange{Kind: "other", Type: ptr(p.Type)}
	switch p.Type {
	case logs.TypeSetRole:
		var b logs.OrgSetRoleBody
		if cbor.Unmarshal(p.Body, &b) == nil {
			c = &ProposalChange{Kind: "set-role", Member: ptr(s.accountName(b.Member)), Role: ptr(string(b.Role))}
		}
	case logs.TypeRemoveMember:
		var b logs.RemoveMemberBody
		if cbor.Unmarshal(p.Body, &b) == nil {
			c = &ProposalChange{Kind: "remove-member", Member: ptr(s.accountName(b.Member))}
		}
	case logs.TypeAddMember:
		var b logs.AddMemberBody
		if cbor.Unmarshal(p.Body, &b) == nil {
			c = &ProposalChange{Kind: "add-member", Member: ptr(s.accountName(b.Member.Account)), Role: ptr(string(b.Role))}
		}
	case logs.TypeSetThreshold:
		var b logs.SetThresholdBody
		if cbor.Unmarshal(p.Body, &b) == nil {
			c = &ProposalChange{Kind: "set-threshold", Threshold: ptr(b.Threshold)}
		}
	case logs.TypeSetPolicy:
		if pol, err := logs.DecodePolicy(p.Body); err == nil {
			c = &ProposalChange{Kind: "set-policy", Settings: ptr(settingsOf(pol))}
		}
	}
	return c
}

// access lists the principals of the org vaults this device validated (AV-5).
func (s *session) access(o adminOrg) []VaultAccessView {
	out := []VaultAccessView{}
	for _, v := range s.vaults {
		vl := s.eng.VaultLog(v.id)
		owner := vl.Owner().Org
		if owner == nil {
			continue
		}
		if owner.Org != o.id {
			continue
		}
		a := VaultAccessView{VaultID: v.id.String(), VaultName: v.name, Principals: []AccessPrincipal{}}
		for _, p := range vl.Principals() {
			r, _ := o.log.RoleAt(p.ID, o.log.Head())
			a.Principals = append(a.Principals, AccessPrincipal{Name: s.accountName(p.ID),
				Role: string(p.RoleAt(vl.Head().Seq)), OrgMember: r != logs.OrgNone})
		}
		out = append(out, a)
	}
	return out
}

// approve approves a proposal the admin view showed (QU-4, QR-5): the relay must still serve exactly the proposal
// shown, else nothing is signed.
func (s *session) approve(ctx context.Context, orgID, proposalID string) (ApprovalResult, error) {
	if err := s.writable(); err != nil {
		return ApprovalResult{}, err
	}
	o, pid, err := s.proposalOf(ctx, orgID, proposalID)
	if err != nil {
		return ApprovalResult{}, err
	}
	payload, ok := s.shown[o.id][pid]
	if !ok {
		return ApprovalResult{}, CodeNotFound // approve only what the admin view showed
	}
	s.guard.expect = map[logs.ID][]byte{pid: payload}
	q, err := s.eng.Approve(ctx, s.d, o.id, pid)
	s.guard.expect = nil
	if err != nil {
		return ApprovalResult{}, err
	}
	return ApprovalResult{Appended: q.Appended, Approvals: q.Approvals, Threshold: q.Threshold}, nil
}

// withdraw deletes a proposal from the relay; with cancel it also appends an anchor to the org log (QR-7).
func (s *session) withdraw(ctx context.Context, orgID, proposalID string, cancel bool) error {
	if err := s.writable(); err != nil {
		return err
	}
	o, pid, err := s.proposalOf(ctx, orgID, proposalID)
	if err != nil {
		return err
	}
	return s.eng.Withdraw(ctx, s.d, o.id, pid, cancel)
}

// proposalOf resolves an administered org and a proposal id.
func (s *session) proposalOf(ctx context.Context, orgID, proposalID string) (adminOrg, logs.ID, error) {
	pid, ok := parseID(proposalID)
	if !ok {
		return adminOrg{}, logs.ID{}, CodeNotFound
	}
	o, err := s.org(ctx, orgID)
	return o, pid, err
}

// ListOrgs lists the orgs the account owns or administers.
func (b *Bindings) ListOrgs() ([]OrgSummary, error) {
	return on(b, func(ctx context.Context, s *session) ([]OrgSummary, error) { return s.listOrgs(ctx), nil })
}

// GetOrgAdmin returns the admin view of an org.
func (b *Bindings) GetOrgAdmin(orgID string) (OrgAdminView, error) {
	return on(b, func(ctx context.Context, s *session) (OrgAdminView, error) { return s.orgAdmin(ctx, orgID) })
}

// ApproveProposal approves a proposal the admin view showed; the UI confirmed the decoded change first.
func (b *Bindings) ApproveProposal(orgID, proposalID string) (ApprovalResult, error) {
	return on(b, func(ctx context.Context, s *session) (ApprovalResult, error) {
		return s.approve(ctx, orgID, proposalID)
	})
}

// WithdrawProposal withdraws a proposal; with cancel it can never land (QR-7).
func (b *Bindings) WithdrawProposal(orgID, proposalID string, cancel bool) error {
	_, err := on(b, func(ctx context.Context, s *session) (struct{}, error) {
		return struct{}{}, s.withdraw(ctx, orgID, proposalID, cancel)
	})
	return err
}
