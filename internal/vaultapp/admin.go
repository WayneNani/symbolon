package vaultapp

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// Org administration of the desktop app (spec/13 §4, AV-7, OI-111): the orgs the account owns or administers, each
// with its validated quorum and policy, members with their authorities, invitations (a server hint), relayed
// proposals as this client checked them and the access matrix of the org vaults this device validated. The only
// writes are approving and withdrawing a proposal; the UI shows the decoded change and asks first (QU-4).

// maxExpiry caps an untrusted proposal expiry for display (as the CLI).
const maxExpiry = 1 << 40

// roleWaiting is the role in an org that did not admit the account yet.
const roleWaiting = "waiting"

// OrgSummary is an org of the account; MyRole is "owner", "admin", "member" or "waiting" (for the admission).
type OrgSummary struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	MyRole string `json:"myRole"`
}

// PolicySettingView is one setting of an org policy with its value before and after a change (13 PO-2, QR-5; equal in
// the policy itself). The settings come from the table in core/logs, so none is left out; known is false for a key
// this client does not know, null is "not set". Values are text without control characters.
type PolicySettingView struct {
	Key     string  `json:"key"`
	Known   bool    `json:"known"`
	Old     *string `json:"old"`
	New     *string `json:"new"`
	Changed bool    `json:"changed"`
}

// OrgPolicyView is the validated quorum and policy of an org (AV-4).
type OrgPolicyView struct {
	Threshold   uint64              `json:"threshold"`
	Admins      int                 `json:"admins"`
	Settings    []PolicySettingView `json:"settings"`
	Supported   bool                `json:"supported"`
	UnknownKeys []string            `json:"unknownKeys"`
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
	// EmergencyAccess counts authorities of an emergency access (spec 12): trusted people can open the account.
	EmergencyAccess int `json:"emergencyAccess"`
}

// InvitationView is an invitation as the server lists it (a hint, AV-2).
type InvitationView struct {
	ID        string  `json:"id"`
	State     string  `json:"state"`
	Account   *string `json:"account"`
	AccountID *string `json:"accountId"`
}

// kindOther is a change this client cannot show in full; it is never approved (QU-4).
const kindOther = "other"

// How the key an add-member binds an account to compares with the pin of this device (PN-1).
const (
	keyPinned   = "pinned"
	keyDiffers  = "differs"
	keyUnpinned = "unpinned"
)

// ProposalChange is the decoded change of a proposal with the values before it (QU-4, logs.Review); the fields of
// other kinds are left out.
type ProposalChange struct {
	Kind         string              `json:"kind"`
	Member       *string             `json:"member,omitempty"`
	AccountID    *string             `json:"accountId,omitempty"`
	Key          *string             `json:"key,omitempty"`
	KeyState     *string             `json:"keyState,omitempty"`
	OldRole      *string             `json:"oldRole,omitempty"`
	Role         *string             `json:"role,omitempty"`
	OldThreshold *uint64             `json:"oldThreshold,omitempty"`
	Threshold    *uint64             `json:"threshold,omitempty"`
	Settings     []PolicySettingView `json:"settings,omitempty"`
	Seq          *uint64             `json:"seq,omitempty"`
	Hash         *string             `json:"hash,omitempty"`
	Type         *string             `json:"type,omitempty"`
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

// OrgAdminView is the view of one org. A plain member sees no invitations, proposals and waiting entries.
type OrgAdminView struct {
	Org         OrgSummary        `json:"org"`
	Policy      OrgPolicyView     `json:"policy"`
	Members     []OrgMemberView   `json:"members"`
	Groups      []OrgGroupView    `json:"groups"`
	Invitations []InvitationView  `json:"invitations"`
	Proposals   []ProposalView    `json:"proposals"`
	Access      []VaultAccessView `json:"access"`
	// Left are accounts that are no members any more and still hold a vault of the org, or whose items are listed from their
	// offboarding (13 OB-2): offboarding them again goes on.
	Left []LeftMember `json:"left"`
	// Waiting are the entries the org log waits for, of accounts that can no longer anchor them (03 AN-4): while
	// there are any, the log is stuck for every member until an owner or admin releases them (ReleaseOrg).
	Waiting []WaitingEntryView `json:"waiting"`
}

// LeftMember is an account that left an org.
type LeftMember struct {
	AccountID string `json:"accountId"`
	Name      string `json:"name"`
}

// ApprovalResult is the outcome of an approval (QR-6).
type ApprovalResult struct {
	Appended  bool   `json:"appended"`
	Approvals int    `json:"approvals"`
	Threshold uint64 `json:"threshold"`
}

// records returns the records of the personal vault with a tag.
func (s *session) records(tag string) []devicelayer.Record {
	return devicelayer.Records(plains(s.read(s.personal())), tag)
}

// accountName returns the handle of the own account, the contact name of another account or its short id.
func (s *session) accountName(id logs.ID) string {
	if id == s.d.Log().Account() {
		return s.rec.Handle
	}
	if name, ok := devicelayer.NameOf(s.records(devicelayer.TagContact), devicelayer.LabelAccount, id); ok {
		return name
	}
	return shortID(id)
}

func shortID(id logs.ID) string { return id.String()[:8] }

// adminOrg is an org of the account with its synced log (nil while the account waits for its admission to an org it knows
// from an earlier membership).
type adminOrg struct {
	id   logs.ID
	name string
	log  *logs.OrgLog
	role logs.OrgRole
	// waiting is what a release would accept when the log waits for an anchor (release.go); nil otherwise.
	waiting *sync.Release
}

// orgs returns the orgs of the directory with the own role at the validated head. An org that is not pinned, that the
// server no longer serves or that does not validate is left out (13 AV-7: the screen lists what this client validated).
func (s *session) orgs(ctx context.Context) []adminOrg {
	var out []adminOrg
	own := s.d.Log().Account()
	seen := map[logs.ID]bool{}
	for _, r := range s.records(devicelayer.TagOrg) {
		id, ok := r.ID(devicelayer.LabelOrg)
		if !ok {
			continue
		}
		if seen[id] {
			continue // a second record of the same org (the first name wins)
		}
		seen[id] = true
		o, waiting, err := s.syncAdminOrg(ctx, id)
		if errors.Is(err, sync.ErrInvited) {
			out = append(out, adminOrg{id: id, name: r.Name})
			continue
		}
		if err != nil {
			continue
		}
		role, _ := o.RoleAt(own, o.Head()) // the head of a synced or replayed log is usable
		out = append(out, adminOrg{id: id, name: r.Name, log: o, role: role, waiting: waiting})
	}
	return out
}

// listOrgs lists the orgs of the account.
func (s *session) listOrgs(ctx context.Context) []OrgSummary {
	out := []OrgSummary{}
	for _, o := range s.orgs(ctx) {
		out = append(out, o.summary())
	}
	return out
}

func (o adminOrg) summary() OrgSummary {
	return OrgSummary{ID: o.id.String(), Name: o.name, MyRole: cmp.Or(string(o.role), roleWaiting)}
}

// memberOrg returns an org in which the account is a member by its id.
func (s *session) memberOrg(ctx context.Context, orgID string) (adminOrg, error) {
	id, _ := parseID(orgID)
	for _, o := range s.orgs(ctx) {
		if o.id == id && o.role != logs.OrgNone {
			return o, nil
		}
	}
	return adminOrg{}, CodeNotFound
}

// org returns an org that the account owns or administers by its id.
func (s *session) org(ctx context.Context, orgID string) (adminOrg, error) {
	o, err := s.memberOrg(ctx, orgID)
	if err != nil {
		return adminOrg{}, err
	}
	if !o.role.Admin() {
		return adminOrg{}, CodeNotFound
	}
	return o, nil
}

// orgAdmin builds the admin view of an org and records the proposals it shows (approve checks against them).
func (s *session) orgAdmin(ctx context.Context, orgID string) (OrgAdminView, error) {
	o, err := s.memberOrg(ctx, orgID)
	if err != nil {
		return OrgAdminView{}, err
	}
	s.viewed[o.id] = o.log.Head()
	v := OrgAdminView{Org: o.summary(), Policy: policyView(o.log), Members: s.members(ctx, o.log), Groups: s.orgGroups(o),
		Access: s.access(o), Left: s.left(o), Invitations: []InvitationView{}, Proposals: []ProposalView{}, Waiting: []WaitingEntryView{}}
	if !o.role.Admin() {
		return v, nil
	}
	v.Waiting = s.waitingView(o)
	if o.waiting != nil {
		return v, nil // a stuck log: proposals and invitations wait too; the view offers the release
	}
	if v.Invitations, err = s.invitations(ctx, o); err != nil {
		return OrgAdminView{}, err
	}
	var vs []sync.ProposalView
	shown, err := s.guard.Record(func() error {
		var err error
		vs, err = s.eng.Proposals(ctx, o.id)
		return err
	})
	if err != nil {
		return OrgAdminView{}, err
	}
	log, err := s.eng.SyncOrg(ctx, o.id) // at least as far as the log the proposals were checked against
	if err != nil {
		return OrgAdminView{}, err
	}
	maps.Copy(shown, s.shown[o.id]) // an id keeps the content it was shown with first, also while the user reads it
	s.shown[o.id] = shown
	for _, p := range vs {
		pv := s.proposalView(log, p)
		if !pv.shown() {
			delete(shown, p.ID) // approve signs only what the view showed (QU-4)
		}
		v.Proposals = append(v.Proposals, pv)
	}
	return v, nil
}

// policyView describes the quorum and the policy at the head (AV-4).
func policyView(o *logs.OrgLog) OrgPolicyView {
	admins := 0
	for _, m := range o.Members() {
		if m.RoleAt(o.Head().Seq).Admin() {
			admins++
		}
	}
	p := o.Policy()
	return OrgPolicyView{Threshold: o.Threshold(), Admins: admins, Settings: settingViews(o.PolicySettings()),
		Supported: p.Supported() == nil, UnknownKeys: append([]string{}, p.Unknown...)}
}

func settingViews(settings []logs.PolicySetting) []PolicySettingView {
	value := func(v logs.PolicyValue) *string {
		if !v.Set {
			return nil
		}
		return ptr(v.String())
	}
	out := make([]PolicySettingView, 0, len(settings))
	for _, s := range settings {
		out = append(out, PolicySettingView{Key: s.Key, Known: s.Known, Old: value(s.Old), New: value(s.New),
			Changed: s.Changed()})
	}
	return out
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
		case logs.AuthorityRecovery:
			v.RecoveryCodes++
		case logs.AuthorityEmergency:
			v.EmergencyAccess++
		}
	}
}

// invitations lists the invitations the server reports (AV-2): open, or redeemed and waiting for admission.
func (s *session) invitations(ctx context.Context, o adminOrg) ([]InvitationView, error) {
	invs, err := s.conn.ListOrgInvites(ctx, o.id)
	if err != nil {
		return nil, err
	}
	waiting := sync.Applicants(o.log, invs)
	out := []InvitationView{}
	for _, inv := range invs {
		v := InvitationView{ID: inv.ID.String(), State: "open"}
		if inv.RedeemedBy != (logs.ID{}) {
			v.Account, v.AccountID = ptr(s.accountName(inv.RedeemedBy)), ptr(inv.RedeemedBy.String())
			if !slices.Contains(waiting, inv.RedeemedBy) {
				continue // admitted meanwhile
			}
			v.State = "waiting"
		}
		out = append(out, v)
	}
	return out, nil
}

// shown reports whether the view says what the proposal changes.
func (v ProposalView) shown() bool {
	if v.Change == nil {
		return false
	}
	return v.Change.Kind != kindOther
}

// proposalView describes a checked proposal; names are local names (contacts), never from the relay.
func (s *session) proposalView(o *logs.OrgLog, p sync.ProposalView) ProposalView {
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
		v.Change = s.change(o, p.Proposal)
		v.ExpiresAt = ptr(iso(time.Unix(int64(min(p.Proposal.Expiry, maxExpiry)), 0)))
	}
	return v
}

// change decodes the change of a proposal against the state at its base (QU-4). A change this client cannot show in
// full is kindOther with its type.
func (s *session) change(o *logs.OrgLog, p *logs.Proposal) *ProposalChange {
	r, err := o.Review(p)
	if err != nil {
		return &ProposalChange{Kind: kindOther, Type: ptr(logs.Printable(p.Type))}
	}
	c := &ProposalChange{Kind: r.Type}
	switch r.Type {
	case logs.TypeSetThreshold:
		c.OldThreshold, c.Threshold = ptr(r.OldThreshold), ptr(r.NewThreshold)
	case logs.TypeSetPolicy:
		c.Settings = settingViews(r.Settings)
	case logs.TypeResolveFork:
		c.Seq, c.Hash = ptr(r.Abandoned.Seq), ptr(r.Abandoned.Hash.String())
	default: // add-member, remove-member and set-role
		c.Member, c.AccountID = ptr(s.personName(r.Member)), ptr(r.Member.String())
		c.OldRole, c.Role = ptr(logs.Printable(string(r.OldRole))), ptr(logs.Printable(string(r.NewRole)))
	}
	if r.Type == logs.TypeAddMember {
		c.Key, c.KeyState = ptr(r.Genesis.String()), ptr(s.keyState(r))
	}
	return c
}

// keyState compares the key of an add-member with the pin of the account.
func (s *session) keyState(r logs.Review) string {
	pin, ok := s.eng.Pin(r.Member)
	if !ok {
		return keyUnpinned
	}
	if pin.Account.Genesis != r.Genesis {
		return keyDiffers
	}
	return keyPinned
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

// left lists the accounts that left an org and are not done with (LeftMember).
func (s *session) left(o adminOrg) []LeftMember {
	out := []LeftMember{}
	add := func(id logs.ID) {
		m := LeftMember{AccountID: id.String(), Name: s.accountName(id)}
		if !o.has(id) && !slices.Contains(out, m) {
			out = append(out, m)
		}
	}
	for _, v := range s.orgVaults(o.id) {
		for _, p := range s.eng.VaultLog(v.ID).Active() {
			if p.Principal.Account != nil {
				add(p.ID)
			}
		}
	}
	for _, r := range s.records(devicelayer.TagOffboarding) {
		id, _ := r.ID(devicelayer.LabelMember)
		if org, _ := r.ID(devicelayer.LabelOrg); org == o.id {
			add(id)
		}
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
	var q sync.QuorumOutcome
	err = s.guard.Expect(map[logs.ID][]byte{pid: payload}, func() error {
		var err error
		q, err = s.eng.Approve(ctx, s.d, o.id, pid)
		return err
	})
	if err != nil {
		return ApprovalResult{}, err
	}
	p, err := logs.DecodeProposal(payload)
	invariant(err) // Approve decoded the same payload
	if q.Appended && p.Type == logs.TypeSetPolicy {
		s.followPolicy(ctx, o.id)
	}
	return outcome(q, nil)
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

// ListOrgs lists the orgs of the account, also those that did not admit it yet.
func (b *Bindings) ListOrgs() ([]OrgSummary, error) {
	return on(b, func(ctx context.Context, s *session) ([]OrgSummary, error) { return s.listOrgs(ctx), nil })
}

// GetOrgAdmin returns the view of an org in which the account is a member.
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
