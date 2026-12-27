package vaultapp

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
	"github.com/WayneNani/symbolon/internal/directory"
)

// Running a family or a team in the app (05 §8, 13, 24 §6): founding and joining an org, its members and groups, its rules,
// and members who leave. What a change does is shown before; every membership change is a signed entry of this account.

// OrgJoined is an org after its invitation was redeemed. An admin still has to admit the account.
type OrgJoined struct {
	OrgID string `json:"orgId"`
	Name  string `json:"name"`
	// Owner is the account that owns the org, whose safety number the user compares; null for an org that this device knows
	// from an earlier membership: it is not used before the admission.
	Owner *ContactView `json:"owner"`
}

// OrgGroupView is a group of an org; the members are account ids.
type OrgGroupView struct {
	GroupID  string   `json:"groupId"`
	Name     string   `json:"name"`
	Members  []string `json:"members"`
	Managers []string `json:"managers"`
}

// OffboardVault is an org vault that a leaving member holds. Kept: the own account is not its admin, one of Admins has to
// remove the member there.
type OffboardVault struct {
	Name   string   `json:"name"`
	Kept   bool     `json:"kept"`
	Admins []string `json:"admins"`
	// Error is the code of a removal that failed; offboarding again continues with it (13 OB-2). Null otherwise.
	Error *string `json:"error"`
}

// OffboardPreview is what an offboarding will do, and what it accepts beside it (05 RV-9).
type OffboardPreview struct {
	Vaults []OffboardVault `json:"vaults"`
	RemovalPreview
}

// OffboardItem is an item that a member who left could read.
type OffboardItem struct {
	Vault string `json:"vault"`
	ExposedItem
}

// OffboardResult is the outcome of an offboarding. Approval is null for an account that was no member any more. Items are
// those of every run so far (OB-2).
type OffboardResult struct {
	Approval *ApprovalResult `json:"approval"`
	Vaults   []OffboardVault `json:"vaults"`
	Items    []OffboardItem  `json:"items"`
}

// VaultGrant is an account that got a vault.
type VaultGrant struct {
	Vault   string `json:"vault"`
	Account string `json:"account"`
}

// DirectorySource says whom the directory names: Names is a pasted list with one user name per line; without it the group
// Group of the SCIM service at URL is asked. The token is used for this call and kept nowhere.
type DirectorySource struct {
	Names string `json:"names"`
	URL   string `json:"url"`
	Group string `json:"group"`
	Token string `json:"token"`
}

// DirectorySuggestion is a difference between the directory and the members (24 DS-1). Kind is "no-account", "invite",
// "admit" or "offboard"; AccountID is empty for "no-account".
type DirectorySuggestion struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	AccountID string `json:"accountId"`
}

// policyDraft is the policy that previewPolicy showed: proposePolicy signs it and nothing else.
type policyDraft struct {
	base   sync.LogRef
	policy *logs.Policy
}

// outcome is the result of a change of an org. The engine refuses a change after which fewer owners and admins are left than
// have to approve one, or no owner (03 OL-2): CodeTooFewAdmins.
func outcome(q sync.QuorumOutcome, err error) (ApprovalResult, error) {
	if errors.Is(err, logs.ErrMalformed) {
		err = CodeTooFewAdmins
	}
	return ApprovalResult{Appended: q.Appended, Approvals: q.Approvals, Threshold: q.Threshold}, err
}

func (s *session) createOrg(ctx context.Context, name string) (string, error) {
	if !s.freeOrgName(name) {
		return "", CodeNameTaken
	}
	ref, err := s.layer().CreateOrg(ctx, name)
	return ref.Org.String(), err
}

func (s *session) freeOrgName(name string) bool {
	return devicelayer.CheckLocalName(name) == nil &&
		!slices.ContainsFunc(s.anchorOrgs(), func(o devicelayer.Org) bool { return o.Name == name })
}

// joinOrg redeems an invitation; an org with a record keeps its name.
func (s *session) joinOrg(ctx context.Context, token, name string) (OrgJoined, error) {
	inv, err := sync.ParseInvitation(strings.TrimSpace(token))
	if err != nil {
		return OrgJoined{}, CodeInvalid
	}
	i := slices.IndexFunc(s.anchorOrgs(), func(o devicelayer.Org) bool { return o.ID == inv.Org.Org })
	if i >= 0 {
		name = s.anchorOrgs()[i].Name
	} else if !s.freeOrgName(name) {
		return OrgJoined{}, CodeNameTaken
	}
	known, err := s.layer().JoinOrg(ctx, inv, name, i >= 0)
	out := OrgJoined{OrgID: inv.Org.Org.String(), Name: name}
	if known {
		o, _ := s.eng.Org(inv.Org.Org)
		out.Owner = s.contact(o.Owner().Account)
	}
	return out, err
}

// managedOrg resolves an org for a change by this device.
func (s *session) managedOrg(ctx context.Context, orgID string) (adminOrg, error) {
	if err := s.writable(); err != nil {
		return adminOrg{}, err
	}
	return s.org(ctx, orgID)
}

func (s *session) invite(ctx context.Context, orgID string) (string, error) {
	o, err := s.managedOrg(ctx, orgID)
	if err != nil {
		return "", err
	}
	inv, err := s.eng.Invite(ctx, o.id)
	return inv.String(), err
}

// applicant resolves an account that redeemed an invitation of the org and waits.
func (s *session) applicant(ctx context.Context, orgID, accountID string) (adminOrg, logs.ID, error) {
	o, err := s.managedOrg(ctx, orgID)
	if err != nil {
		return adminOrg{}, logs.ID{}, err
	}
	waiting, err := s.eng.Waiting(ctx, o.id)
	if err != nil {
		return adminOrg{}, logs.ID{}, err
	}
	id, _ := parseID(accountID)
	if !slices.Contains(waiting, id) {
		return adminOrg{}, logs.ID{}, CodeNotFound
	}
	return o, id, nil
}

// meet pins an applicant (02 PN-1), so that the user can compare the safety number.
func (s *session) meet(ctx context.Context, orgID, accountID string) (ContactView, error) {
	_, id, err := s.applicant(ctx, orgID, accountID)
	if err != nil {
		return ContactView{}, err
	}
	if _, err := s.eng.Contact(ctx, id); err != nil {
		return ContactView{}, err
	}
	return *s.contact(id), nil
}

// admit admits an applicant whose safety number the user compared, now (number) or before, under a contact name.
func (s *session) admit(ctx context.Context, orgID, accountID, name, number string) error {
	o, id, err := s.applicant(ctx, orgID, accountID)
	if err != nil {
		return err
	}
	if s.contactName(id) == "" && !s.freeName(name) {
		return CodeNameTaken
	}
	if pinState(s.eng, id) != sync.PinVerified {
		if err := s.recordContact(ctx, id, s.eng.VerifyContact(ctx, id, number)); err != nil {
			return err
		}
	}
	pin, _ := s.eng.Pin(id)
	if err := s.layer().RecordContact(ctx, name, pin.Account); err != nil {
		return err
	}
	return s.eng.AddMember(ctx, s.d, o.id, id)
}

// orgMember resolves an org and one of its members other than the own account.
func (s *session) orgMember(ctx context.Context, orgID, accountID string) (adminOrg, logs.ID, error) {
	o, err := s.managedOrg(ctx, orgID)
	if err != nil {
		return adminOrg{}, logs.ID{}, err
	}
	id, _ := parseID(accountID)
	if id == s.d.Log().Account() || !o.has(id) {
		return adminOrg{}, logs.ID{}, CodeNotFound
	}
	return o, id, nil
}

// has reports whether an account is a member of the org.
func (o adminOrg) has(id logs.ID) bool {
	r, _ := o.log.RoleAt(id, o.log.Head())
	return r != logs.OrgNone
}

func (s *session) setRole(ctx context.Context, orgID, accountID, role string) (ApprovalResult, error) {
	o, id, err := s.orgMember(ctx, orgID, accountID)
	if err != nil {
		return ApprovalResult{}, err
	}
	r := logs.OrgRole(role)
	if !slices.Contains([]logs.OrgRole{logs.OrgOwner, logs.OrgAdmin, logs.OrgMember}, r) {
		return ApprovalResult{}, CodeInvalid
	}
	return outcome(s.eng.SetOrgRole(ctx, s.d, o.id, id, r, s.viewed[o.id]))
}

func (s *session) removeMember(ctx context.Context, orgID, accountID string) (ApprovalResult, error) {
	o, id, err := s.orgMember(ctx, orgID, accountID)
	if err != nil {
		return ApprovalResult{}, err
	}
	return s.dismiss(ctx, o, id)
}

// dismiss removes a member from the org, or names the proposal that waits for it already: another one would need its own
// approvals.
func (s *session) dismiss(ctx context.Context, o adminOrg, id logs.ID) (ApprovalResult, error) {
	if r, _ := o.log.RoleAt(id, o.log.Head()); r.Admin() && o.log.Threshold() > 1 {
		open, err := s.eng.Proposals(ctx, o.id)
		if err != nil {
			return ApprovalResult{}, err
		}
		for _, p := range open {
			if p.Status != sync.ProposalOpen {
				continue
			}
			if r, _ := o.log.Review(p.Proposal); r.Type == logs.TypeRemoveMember && r.Member == id { // an error leaves r empty
				return ApprovalResult{Approvals: len(p.Approvers), Threshold: p.Threshold}, nil
			}
		}
	}
	return outcome(s.eng.RemoveMember(ctx, s.d, o.id, id))
}

// orgGroups lists the groups of an org with their local names.
func (s *session) orgGroups(o adminOrg) []OrgGroupView {
	out := []OrgGroupView{}
	for _, g := range o.log.Groups() {
		out = append(out, OrgGroupView{GroupID: g.ID.String(), Name: s.groupName(g.ID), Members: idTexts(g.Members), Managers: idTexts(g.Managers)})
	}
	return out
}

// groupName is the local name of a group, or its short id.
func (s *session) groupName(id logs.ID) string {
	if name, ok := devicelayer.NameOf(s.records(devicelayer.TagGroup), devicelayer.LabelGroup, id); ok {
		return name
	}
	return shortID(id)
}

func idTexts(ids []logs.ID) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, id.String())
	}
	return out
}

// setGroup sets the members and managers of a group; groupID is "" for a new one. The engine decides who may (05 OL-3).
func (s *session) setGroup(ctx context.Context, orgID, groupID, name string, members, managers []string) error {
	if err := s.writable(); err != nil {
		return err
	}
	o, err := s.memberOrg(ctx, orgID)
	if err != nil {
		return err
	}
	records := s.records(devicelayer.TagGroup)
	id, named := logs.NewID(), false
	if groupID != "" {
		id, _ = parseID(groupID)
		if _, ok := o.log.Group(id); !ok {
			return CodeNotFound
		}
		_, named = devicelayer.NameOf(records, devicelayer.LabelGroup, id)
	}
	if !named {
		taken := slices.ContainsFunc(records, func(r devicelayer.Record) bool {
			org, _ := r.ID(devicelayer.LabelOrg)
			return org == o.id && r.Name == name
		})
		if taken || devicelayer.CheckLocalName(name) != nil {
			return CodeNameTaken
		}
	}
	return s.layer().SetGroup(ctx, o.id, id, name, named, ids(members), ids(managers), s.viewed[o.id])
}

// previewPolicy shows what the values (text, devicelayer.ParsePolicyValue) change in the policy and keeps the result.
func (s *session) previewPolicy(ctx context.Context, orgID string, values map[string]string) ([]PolicySettingView, error) {
	o, err := s.managedOrg(ctx, orgID)
	if err != nil {
		return nil, err
	}
	delete(s.drafts, o.id)
	p, err := devicelayer.PolicyWith(o.log.Policy(), values)
	if err != nil {
		return nil, err
	}
	change, err := o.log.PolicyChange(p)
	if err != nil {
		return nil, err
	}
	s.drafts[o.id] = policyDraft{base: o.log.Head(), policy: p}
	return settingViews(change), nil
}

// proposePolicy signs the policy shown, on the position it was compared with (13 QR-3); CodeChanged if another admin was faster.
func (s *session) proposePolicy(ctx context.Context, orgID string) (ApprovalResult, error) {
	o, err := s.managedOrg(ctx, orgID)
	if err != nil {
		return ApprovalResult{}, err
	}
	draft, ok := s.drafts[o.id]
	if !ok {
		return ApprovalResult{}, CodeNotFound
	}
	delete(s.drafts, o.id)
	q, err := s.eng.SetPolicy(ctx, s.d, o.id, draft.policy, draft.base)
	if q.Appended {
		s.followPolicy(ctx, o.id)
	}
	return outcome(q, err)
}

// followPolicy keeps the server's mirror of the IdP policy in step (24 IP-15). A refusal is left for the next login of an
// owner or admin, which sets it, too.
func (s *session) followPolicy(ctx context.Context, org logs.ID) {
	o, err := s.eng.SyncOrg(ctx, org)
	conn, ok := s.conn.(sync.IdPTransport)
	if err != nil || !ok {
		return
	}
	_ = devicelayer.FollowIdPPolicy(ctx, conn, o, func() { s.linkIdPVaults(ctx, conn, org) })
}

func (s *session) setThreshold(ctx context.Context, orgID string, n int) (ApprovalResult, error) {
	o, err := s.managedOrg(ctx, orgID)
	if err != nil {
		return ApprovalResult{}, err
	}
	return outcome(s.eng.SetThreshold(ctx, s.d, o.id, uint64(max(n, 0)), s.viewed[o.id]))
}

// orgVaults returns the vaults of an org that this device knows, also those that do not validate (04 HD-12).
func (s *session) orgVaults(org logs.ID) []devicelayer.Vault {
	return slices.DeleteFunc(s.anchorVaults(), func(v devicelayer.Vault) bool {
		o := s.eng.VaultLog(v.ID).Owner().Org
		return o == nil || o.Org != org
	})
}

// removers names the admins of a vault who can take it from an account.
func (s *session) removers(vault, account logs.ID) []string {
	out := []string{}
	vl := s.eng.VaultLog(vault)
	for _, p := range vl.Principals() {
		if p.ID != account && p.RoleAt(vl.Head().Seq) == logs.RoleAdmin {
			out = append(out, s.accountName(p.ID))
		}
	}
	return out
}

// leaver resolves an org and the account that leaves it; it may be out of the org already (13 OB-2).
func (s *session) leaver(ctx context.Context, orgID, accountID string) (adminOrg, logs.ID, error) {
	o, err := s.managedOrg(ctx, orgID)
	if err != nil {
		return adminOrg{}, logs.ID{}, err
	}
	id, ok := parseID(accountID)
	if !ok || id == s.d.Log().Account() {
		return adminOrg{}, logs.ID{}, CodeNotFound
	}
	return o, id, nil
}

// currentVaults syncs, because another admin may have shared a vault since the last sync, and returns the vaults of an org
// and those of them that could not be read.
func (s *session) currentVaults(ctx context.Context, org logs.ID) (all []devicelayer.Vault, failed []logs.ID, err error) {
	failed, err = s.refresh(ctx)
	return s.orgVaults(org), failed, err
}

// previewOffboard names the org vaults that the member holds and what their removal accepts.
func (s *session) previewOffboard(ctx context.Context, orgID, accountID string) (OffboardPreview, error) {
	o, id, err := s.leaver(ctx, orgID, accountID)
	if err != nil {
		return OffboardPreview{}, err
	}
	vaults, failed, err := s.currentVaults(ctx, o.id)
	if err != nil {
		return OffboardPreview{}, err
	}
	out := OffboardPreview{Vaults: []OffboardVault{}, RemovalPreview: RemovalPreview{Changes: []WaitingChange{}}}
	for _, v := range vaults {
		holds := len(s.layer().Members(v.ID, []logs.ID{id})) > 0
		vl := s.eng.VaultLog(v.ID)
		role, _ := vl.RoleAt(s.d.Log().Account(), vl.Head())
		if slices.Contains(failed, v.ID) { // also one that waits for the member's own anchor: its changes are shown below
			out.Vaults = append(out.Vaults, OffboardVault{Name: v.Name, Admins: []string{}, Error: ptr(string(CodeUnavailable))})
		} else if holds {
			out.Vaults = append(out.Vaults, OffboardVault{Name: v.Name, Kept: role != logs.RoleAdmin, Admins: s.removers(v.ID, id)})
		}
		if !holds || role != logs.RoleAdmin {
			continue
		}
		p := s.waitingChanges(ctx, v.ID, []logs.ID{id})
		out.Unknown = out.Unknown || p.Unknown
		out.Changes = append(out.Changes, p.Changes...)
	}
	return out, nil
}

// offboard removes a member from the org and from every org vault this device administers (13 OB-1). A vault that fails does
// not stop the others; running it again continues.
func (s *session) offboard(ctx context.Context, orgID, accountID string) (OffboardResult, error) {
	o, id, err := s.leaver(ctx, orgID, accountID)
	if err != nil {
		return OffboardResult{}, err
	}
	vaults, failed, err := s.currentVaults(ctx, o.id)
	if err != nil {
		return OffboardResult{}, err
	}
	out := OffboardResult{Vaults: []OffboardVault{}, Items: []OffboardItem{}}
	if o.has(id) {
		r, err := s.dismiss(ctx, o, id)
		if err != nil && !errors.Is(err, sync.ErrMirror) { // with it the entry is in the log
			return OffboardResult{}, err
		}
		out.Approval = &r
	}
	expose := func(vault string, es []devicelayer.Exposed) {
		for _, e := range es {
			out.Items = append(out.Items, OffboardItem{Vault: vault, ExposedItem: exposedItem(e)})
		}
	}
	records := s.records(devicelayer.TagOffboarding)
	for _, v := range vaults {
		var r devicelayer.VaultRemoval
		err := s.asking(ctx, func() (err error) {
			r, err = s.layer().OffboardVault(ctx, o.id, id, v, records, func() ([]items.ID, error) {
				return s.layer().RevokeFrom(ctx, v.ID, []logs.ID{id})
			})
			return err
		})
		if err != nil {
			expose(v.Name, s.layer().Exposed(v.ID, r.Items)) // no record names them
		} else if slices.Contains(failed, v.ID) {
			err = CodeUnavailable // what this device knows of the vault may be old
		}
		view := OffboardVault{Name: v.Name, Kept: r.Kept, Admins: s.removers(v.ID, id)}
		if err != nil {
			view.Error = ptr(string(codeOf(err)))
		}
		if r.Kept || r.Revoked || err != nil {
			out.Vaults = append(out.Vaults, view)
		}
	}
	for _, r := range devicelayer.Offboardings(s.records(devicelayer.TagOffboarding), o.id, id) {
		expose(r.Name, devicelayer.Rotation(r))
	}
	return out, nil
}

// grantAdmins gives the owners and admins of an org every org vault this device administers if the policy says so (13 PO-7).
func (s *session) grantAdmins(ctx context.Context, orgID string) ([]VaultGrant, error) {
	o, err := s.managedOrg(ctx, orgID)
	if err != nil {
		return nil, err
	}
	out := []VaultGrant{}
	var failed error
	for _, v := range s.orgVaults(o.id) {
		granted, err := s.eng.GrantAdmins(ctx, s.d, v.ID)
		if err != nil && !errors.Is(err, sync.ErrMirror) { // with it the entry is in the log
			failed = cmp.Or(failed, err)
			continue
		}
		for _, id := range granted {
			out = append(out, VaultGrant{Vault: v.Name, Account: s.accountName(id)})
		}
	}
	return out, failed
}

// compareDirectory compares the members with a directory (24 DS-1); nothing is changed.
func (s *session) compareDirectory(ctx context.Context, orgID string, names []string) ([]DirectorySuggestion, error) {
	o, err := s.org(ctx, orgID)
	if err != nil {
		return nil, err
	}
	invites, err := s.conn.ListOrgInvites(ctx, o.id)
	if err != nil {
		return nil, err
	}
	list, err := devicelayer.CompareDirectory(o.log, s.d.Log().Account(), names, invites,
		func(handle string) (logs.ID, error) { return s.app.cfg.Net.Resolve(ctx, s.rec.Server, handle) })
	if err != nil {
		return nil, err
	}
	out := make([]DirectorySuggestion, 0, len(list))
	for _, d := range list {
		v := DirectorySuggestion{Kind: d.Kind, Name: d.Handle}
		if d.Kind != devicelayer.SuggestNoAccount {
			v.AccountID = d.Account.String()
		}
		if d.Handle == "" {
			v.Name = s.accountName(d.Account)
		}
		out = append(out, v)
	}
	return out, nil
}

// resetIdP drops the binding of a member to an account of the IdP at the server (24 IP-12).
func (s *session) resetIdP(ctx context.Context, orgID, accountID string) error {
	o, id, err := s.orgMember(ctx, orgID, accountID)
	if err != nil {
		return err
	}
	conn, ok := s.conn.(sync.IdPTransport)
	if !ok || o.log.Policy().IdP == nil {
		return CodeInvalid
	}
	if err := conn.ResetIdPSubject(ctx, o.id, id); !errors.Is(err, sync.ErrNotFound) { // a member who never logged in has none
		return err
	}
	return nil
}

// CreateOrg creates an org of the own account and returns its id; "name-taken" for a name that is taken or not allowed.
func (b *Bindings) CreateOrg(name string) (string, error) {
	return changing(b, func(ctx context.Context, s *session) (string, error) { return s.createOrg(ctx, name) })
}

// JoinOrg redeems an invitation. "invalid" for a text that is none, "name-taken" as CreateOrg; an org that has a name here
// keeps it.
func (b *Bindings) JoinOrg(invitation, name string) (OrgJoined, error) {
	return changing(b, func(ctx context.Context, s *session) (OrgJoined, error) { return s.joinOrg(ctx, invitation, name) })
}

// InviteMember creates an invitation, which is valid once and for 7 days.
func (b *Bindings) InviteMember(orgID string) (string, error) {
	return on(b, func(ctx context.Context, s *session) (string, error) { return s.invite(ctx, orgID) })
}

// CopyInvitation copies an invitation that InviteMember returned to the clipboard.
func (b *Bindings) CopyInvitation(invitation string) (CopyResult, error) {
	return on(b, func(context.Context, *session) (CopyResult, error) {
		inv, err := sync.ParseInvitation(invitation)
		if err != nil {
			return CopyResult{}, CodeInvalid // the window copies nothing else this way
		}
		return b.copy(inv.String())
	})
}

// MeetApplicant pins an account that redeemed an invitation and returns the safety number to compare. "key-changed" if the
// account is known with another key.
func (b *Bindings) MeetApplicant(orgID, accountID string) (ContactView, error) {
	return on(b, func(ctx context.Context, s *session) (ContactView, error) { return s.meet(ctx, orgID, accountID) })
}

// AdmitMember admits an applicant. safetyNumber is the number the applicant read out ("invalid" if it differs), "" for a
// contact that is verified already; name is the contact name, ignored for an account that has one.
func (b *Bindings) AdmitMember(orgID, accountID, name, safetyNumber string) error {
	return follow(b, func(ctx context.Context, s *session) error { return s.admit(ctx, orgID, accountID, name, safetyNumber) })
}

// SetMemberRole changes the role of a member to "owner", "admin" or "member" (05 OL-6); "changed" as SetOrgGroup.
func (b *Bindings) SetMemberRole(orgID, accountID, role string) (ApprovalResult, error) {
	return on(b, func(ctx context.Context, s *session) (ApprovalResult, error) {
		return s.setRole(ctx, orgID, accountID, role)
	})
}

// RemoveMember removes a member from the org only: vaults the member holds stay until their admins act (05 OL-5).
func (b *Bindings) RemoveMember(orgID, accountID string) (ApprovalResult, error) {
	return on(b, func(ctx context.Context, s *session) (ApprovalResult, error) {
		return s.removeMember(ctx, orgID, accountID)
	})
}

// PreviewOffboard shows what OffboardMember will do.
func (b *Bindings) PreviewOffboard(orgID, accountID string) (OffboardPreview, error) {
	return on(b, func(ctx context.Context, s *session) (OffboardPreview, error) {
		return s.previewOffboard(ctx, orgID, accountID)
	})
}

// OffboardMember removes a member from the org and from its vaults that this account administers, changes their keys and
// returns what the member could read. Calling it again continues.
func (b *Bindings) OffboardMember(orgID, accountID string) (OffboardResult, error) {
	return changing(b, func(ctx context.Context, s *session) (OffboardResult, error) {
		return s.offboard(ctx, orgID, accountID)
	})
}

// SetOrgGroup sets the members and managers (account ids) of a group, groupID "" for a new one. The name counts for a group that
// has none here; "name-taken" as CreateOrg, "changed" if the org is not as GetOrgAdmin showed it any more.
func (b *Bindings) SetOrgGroup(orgID, groupID, name string, members, managers []string) error {
	return follow(b, func(ctx context.Context, s *session) error {
		return s.setGroup(ctx, orgID, groupID, name, members, managers)
	})
}

// PreviewOrgPolicy shows every setting with its value before and after a change of the given ones; "invalid" for a value that is
// not allowed.
func (b *Bindings) PreviewOrgPolicy(orgID string, values map[string]string) ([]PolicySettingView, error) {
	return on(b, func(ctx context.Context, s *session) ([]PolicySettingView, error) {
		return s.previewPolicy(ctx, orgID, values)
	})
}

// ProposeOrgPolicy proposes the policy that PreviewOrgPolicy showed last; "changed" if somebody else changed the org meanwhile.
func (b *Bindings) ProposeOrgPolicy(orgID string) (ApprovalResult, error) {
	return on(b, func(ctx context.Context, s *session) (ApprovalResult, error) { return s.proposePolicy(ctx, orgID) })
}

// SetOrgThreshold proposes how many owners and admins a change of the org needs; "changed" as SetOrgGroup.
func (b *Bindings) SetOrgThreshold(orgID string, threshold int) (ApprovalResult, error) {
	return on(b, func(ctx context.Context, s *session) (ApprovalResult, error) {
		return s.setThreshold(ctx, orgID, threshold)
	})
}

// GrantVaultAdmins gives the org's owners and admins the org vaults this account administers, if the policy has admin_access.
func (b *Bindings) GrantVaultAdmins(orgID string) ([]VaultGrant, error) {
	return changing(b, func(ctx context.Context, s *session) ([]VaultGrant, error) { return s.grantAdmins(ctx, orgID) })
}

// CompareDirectory compares the members of an org with a directory and suggests what to do; nothing is changed. The directory
// is asked without the app's lock.
func (b *Bindings) CompareDirectory(orgID string, source DirectorySource) ([]DirectorySuggestion, error) {
	names, err := run(b, func(ctx context.Context) ([]string, error) { return directoryNames(ctx, source) })
	if err != nil {
		return nil, err
	}
	return on(b, func(ctx context.Context, s *session) ([]DirectorySuggestion, error) {
		return s.compareDirectory(ctx, orgID, names)
	})
}

func directoryNames(ctx context.Context, src DirectorySource) ([]string, error) {
	if strings.TrimSpace(src.Names) != "" {
		return directory.ParseList([]byte(src.Names))
	}
	return directory.SCIM{Base: src.URL, Token: src.Token}.Members(ctx, src.Group)
}

// ResetIdPAccount lets a member log in with another account of the org's IdP (24 IP-12).
func (b *Bindings) ResetIdPAccount(orgID, accountID string) error {
	_, err := on(b, func(ctx context.Context, s *session) (struct{}, error) {
		return struct{}{}, s.resetIdP(ctx, orgID, accountID)
	})
	return err
}
