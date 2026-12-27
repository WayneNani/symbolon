package mobile

import (
	"strings"

	"github.com/WayneNani/symbolon/internal/vaultapp"
)

// Families and organisations on the phone (05 §8, 13 §4): founding and joining, admitting and removing members, their roles,
// groups, and the approval of proposals. Rules, the offboarding from every vault and the directory are left to the desktop
// app. The operations are those of internal/vaultapp.

// Org is an org of the account; Role is "owner", "admin", "member" or "waiting" (for the admission).
type Org struct {
	ID   string
	Name string
	Role string
}

// OrgList is a list of orgs.
type OrgList struct{ v []Org }

// Len returns the number of orgs.
func (l *OrgList) Len() int { return len(l.v) }

// Get returns org i, nil if i is out of range.
func (l *OrgList) Get(i int) *Org { return get(l.v, i) }

// Orgs lists the orgs of the account.
func (x *App) Orgs() (*OrgList, error) {
	vs, err := x.b.ListOrgs()
	if err != nil {
		return nil, err
	}
	out := make([]Org, 0, len(vs))
	for _, v := range vs {
		out = append(out, Org{ID: v.ID, Name: v.Name, Role: v.MyRole})
	}
	return &OrgList{v: out}, nil
}

// OrgMember is a member of an org, or an applicant (Role is "" then, Pin and Devices are not set). Pin is "me" for the own
// account.
type OrgMember struct {
	ID      string
	Name    string
	Role    string
	Pin     string
	Devices int
}

// OrgMemberList is a list of members.
type OrgMemberList struct{ v []OrgMember }

// Len returns the number of members.
func (l *OrgMemberList) Len() int { return len(l.v) }

// Get returns member i, nil if i is out of range.
func (l *OrgMemberList) Get(i int) *OrgMember { return get(l.v, i) }

// OrgGroup is a group of an org; Members and Managers are account ids.
type OrgGroup struct {
	ID       string
	Name     string
	Members  *StringList
	Managers *StringList
}

// OrgGroupList is a list of groups.
type OrgGroupList struct{ v []OrgGroup }

// Len returns the number of groups.
func (l *OrgGroupList) Len() int { return len(l.v) }

// Get returns group i, nil if i is out of range.
func (l *OrgGroupList) Get(i int) *OrgGroup { return get(l.v, i) }

// PolicyChange is a setting of the policy that a proposal changes; Old and New are "" where it is not set.
type PolicyChange struct {
	Key string
	Old string
	New string
}

// PolicyChangeList is a list of changed settings.
type PolicyChangeList struct{ v []PolicyChange }

// Len returns the number of settings.
func (l *PolicyChangeList) Len() int { return len(l.v) }

// Get returns setting i, nil if i is out of range.
func (l *PolicyChangeList) Get(i int) *PolicyChange { return get(l.v, i) }

// Proposal is a change of an org that needs more signatures (13 QR-4). Status is "open", "stale", "expired" or "invalid".
// Kind is "set-role", "remove-member", "add-member", "set-threshold", "set-policy" or "resolve-fork" with the fields that
// belong to it; "other" (its type is in Type) and "" (unreadable) cannot be approved (03 QU-4).
type Proposal struct {
	ID           string
	Status       string
	Kind         string
	Member       string
	AccountID    string
	Key          string
	KeyState     string
	OldRole      string
	Role         string
	OldThreshold int64
	Threshold    int64
	Settings     *PolicyChangeList
	Seq          int64
	Hash         string
	Type         string
	Approvers    *StringList
	Needed       int64
	Forged       int
	ExpiresAt    string
	ApprovedByMe bool
}

// ProposalList is a list of proposals.
type ProposalList struct{ v []Proposal }

// Len returns the number of proposals.
func (l *ProposalList) Len() int { return len(l.v) }

// Get returns proposal i, nil if i is out of range.
func (l *ProposalList) Get(i int) *Proposal { return get(l.v, i) }

// OrgView is one org. Applicants redeemed an invitation and wait for their admission; Invited counts the invitations nobody
// used; Stuck names the accounts whose changes nobody can confirm (03 AN-4): until ReleaseOrg the org cannot be changed.
type OrgView struct {
	ID         string
	Name       string
	Role       string
	Threshold  int64
	Admins     int
	Members    *OrgMemberList
	Groups     *OrgGroupList
	Applicants *OrgMemberList
	Invited    int
	Proposals  *ProposalList
	Stuck      *StringList
}

// OrgDetails describes an org that admitted the account.
func (x *App) OrgDetails(orgID string) (*OrgView, error) {
	v, err := x.b.GetOrgAdmin(orgID)
	if err != nil {
		return nil, err
	}
	out := &OrgView{ID: v.Org.ID, Name: v.Org.Name, Role: v.Org.MyRole, Threshold: int64(v.Policy.Threshold), //nolint:gosec // G115: at most the number of admins
		Admins: v.Policy.Admins}
	var members, applicants []OrgMember
	for _, m := range v.Members {
		members = append(members, OrgMember{ID: m.AccountID, Name: m.Name, Role: m.Role, Pin: m.Pin, Devices: m.HardwareDevices + m.SoftwareDevices})
	}
	for _, i := range v.Invitations {
		switch i.State {
		case "waiting":
			applicants = append(applicants, OrgMember{ID: deref(i.AccountID), Name: deref(i.Account)})
		case "open":
			out.Invited++
		}
	}
	var groups []OrgGroup
	for _, g := range v.Groups {
		groups = append(groups, OrgGroup{ID: g.GroupID, Name: g.Name, Members: stringList(g.Members), Managers: stringList(g.Managers)})
	}
	var proposals []Proposal
	for _, p := range v.Proposals {
		proposals = append(proposals, proposal(p))
	}
	var stuck []string
	for _, w := range v.Waiting {
		stuck = append(stuck, w.Account)
	}
	out.Members, out.Applicants, out.Groups = &OrgMemberList{v: members}, &OrgMemberList{v: applicants}, &OrgGroupList{v: groups}
	out.Proposals, out.Stuck = &ProposalList{v: proposals}, stringList(stuck)
	return out, nil
}

func proposal(p vaultapp.ProposalView) Proposal {
	out := Proposal{ID: p.ID, Status: p.Status, Approvers: stringList(p.Approvers), Needed: int64(p.Threshold), //nolint:gosec // G115: as Threshold
		Forged: p.Forged, ExpiresAt: deref(p.ExpiresAt), ApprovedByMe: p.ApprovedByMe, Settings: &PolicyChangeList{}}
	c := p.Change
	if c == nil {
		return out
	}
	out.Kind, out.Member, out.AccountID, out.Key, out.KeyState = c.Kind, deref(c.Member), deref(c.AccountID), deref(c.Key), deref(c.KeyState)
	out.OldRole, out.Role, out.Hash, out.Type = deref(c.OldRole), deref(c.Role), deref(c.Hash), deref(c.Type)
	out.OldThreshold, out.Threshold, out.Seq = number(c.OldThreshold), number(c.Threshold), number(c.Seq)
	for _, s := range c.Settings {
		if s.Changed {
			out.Settings.v = append(out.Settings.v, PolicyChange{Key: s.Key, Old: deref(s.Old), New: deref(s.New)})
		}
	}
	return out
}

func number(n *uint64) int64 {
	if n == nil {
		return 0
	}
	return int64(*n) //nolint:gosec // G115: a position in a log or a number of accounts
}

// CreateOrg founds an org and returns its id; CodeNameTaken for a name that is taken or not allowed.
func (x *App) CreateOrg(name string) (string, error) { return x.b.CreateOrg(name) }

// OrgJoined is an org after its invitation was redeemed. Owner is the account whose safety number the user compares, nil for
// an org that this device knows from an earlier membership.
type OrgJoined struct {
	OrgID string
	Name  string
	Owner *Contact
}

// JoinOrg redeems an invitation ("symbolon-org:…"); name is the local name of the org. CodeInvalid for a text that is no
// invitation, CodeNotFound for one that was used or is over.
func (x *App) JoinOrg(invitation, name string) (*OrgJoined, error) {
	v, err := x.b.JoinOrg(invitation, name)
	if err != nil {
		return nil, err
	}
	out := &OrgJoined{OrgID: v.OrgID, Name: v.Name}
	if v.Owner != nil {
		c := contact(*v.Owner)
		out.Owner = &c
	}
	return out, nil
}

// InviteMember creates an invitation, which is valid once and for 7 days.
func (x *App) InviteMember(orgID string) (string, error) { return x.b.InviteMember(orgID) }

// CopyInvitation copies an invitation that InviteMember returned to the clipboard and returns the seconds after which it is
// cleared.
func (x *App) CopyInvitation(invitation string) (int, error) {
	r, err := x.b.CopyInvitation(invitation)
	return r.ClearsAfterSeconds, err
}

// MeetApplicant pins an applicant, so that the safety number can be compared (02 PN-1). CodeKeyChanged: known with another key.
func (x *App) MeetApplicant(orgID, accountID string) (*Contact, error) {
	v, err := x.b.MeetApplicant(orgID, accountID)
	if err != nil {
		return nil, err
	}
	c := contact(v)
	return &c, nil
}

// AdmitMember admits an applicant with the number that this person read out (CodeInvalid if it differs), "" for a verified
// contact; name is the contact name of an account that has none.
func (x *App) AdmitMember(orgID, accountID, name, safetyNumber string) error {
	return x.b.AdmitMember(orgID, accountID, name, safetyNumber)
}

// Approval is the outcome of a change that may need several signatures: Done, or Approvals of Needed (13 QR-6).
type Approval struct {
	Done      bool
	Approvals int
	Needed    int64
}

func approval(r vaultapp.ApprovalResult, err error) (*Approval, error) {
	if err != nil {
		return nil, err
	}
	return &Approval{Done: r.Appended, Approvals: r.Approvals, Needed: int64(r.Threshold)}, nil //nolint:gosec // G115: at most the number of admins
}

// SetMemberRole gives a member the role "owner", "admin" or "member"; CodeTooFewAdmins if too few would be left.
func (x *App) SetMemberRole(orgID, accountID, role string) (*Approval, error) {
	return approval(x.b.SetMemberRole(orgID, accountID, role))
}

// RemoveMember removes a member from the org. The vaults this account holds stay with it (05 OL-5).
func (x *App) RemoveMember(orgID, accountID string) (*Approval, error) {
	return approval(x.b.RemoveMember(orgID, accountID))
}

// SetOrgGroup sets the members and managers of a group (account ids separated by spaces); groupID is "" for a new one, which
// gets name.
func (x *App) SetOrgGroup(orgID, groupID, name, members, managers string) error {
	return x.b.SetOrgGroup(orgID, groupID, name, strings.Fields(members), strings.Fields(managers))
}

// ApproveProposal signs a proposal that OrgDetails showed.
func (x *App) ApproveProposal(orgID, proposalID string) (*Approval, error) {
	return approval(x.b.ApproveProposal(orgID, proposalID))
}

// WithdrawProposal deletes a proposal at the server; with cancel no signature for it can be used later (13 QR-7).
func (x *App) WithdrawProposal(orgID, proposalID string, cancel bool) error {
	return x.b.WithdrawProposal(orgID, proposalID, cancel)
}

// ReleaseOrg releases the accounts that OrgView.Stuck named (03 AN-4); the user asked them before.
func (x *App) ReleaseOrg(orgID string) error {
	_, err := x.b.ReleaseOrg(orgID)
	return err
}
