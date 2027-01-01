package mobile

import "strings"

// Families and organisations on the phone (05 §8, 13 §4): founding and joining, admitting and removing members, their roles,
// groups, and the approval of proposals. Rules, the offboarding from every vault and the directory are left to the desktop
// app. The operations are those of internal/vaultapp.

// Orgs lists the orgs of the account.
func (x *App) Orgs() (string, error) { return asJSON(x.b.ListOrgs()) }

// OrgDetails describes an org that admitted the account.
func (x *App) OrgDetails(orgID string) (string, error) { return asJSON(x.b.GetOrgAdmin(orgID)) }

// CreateOrg founds an org and returns its id; CodeNameTaken for a name that is taken or not allowed.
func (x *App) CreateOrg(name string) (string, error) { return x.b.CreateOrg(name) }

// JoinOrg redeems an invitation ("symbolon-org:…"); name is the local name of the org. CodeInvalid for a text that is no
// invitation, CodeNotFound for one that was used or is over.
func (x *App) JoinOrg(invitation, name string) (string, error) {
	return asJSON(x.b.JoinOrg(invitation, name))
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
func (x *App) MeetApplicant(orgID, accountID string) (string, error) {
	return asJSON(x.b.MeetApplicant(orgID, accountID))
}

// AdmitMember admits an applicant with the number that this person read out (CodeInvalid if it differs), "" for a verified
// contact; name is the contact name of an account that has none.
func (x *App) AdmitMember(orgID, accountID, name, safetyNumber string) error {
	return x.b.AdmitMember(orgID, accountID, name, safetyNumber)
}

// SetMemberRole gives a member the role "owner", "admin" or "member"; CodeTooFewAdmins if too few would be left. Like the
// other changes of an org it tells whether further signatures are needed (13 QR-6).
func (x *App) SetMemberRole(orgID, accountID, role string) (string, error) {
	return asJSON(x.b.SetMemberRole(orgID, accountID, role))
}

// RemoveMember removes a member from the org. The vaults this account holds stay with it (05 OL-5).
func (x *App) RemoveMember(orgID, accountID string) (string, error) {
	return asJSON(x.b.RemoveMember(orgID, accountID))
}

// SetOrgGroup sets the members and managers of a group (account ids separated by spaces); groupID is "" for a new one, which
// gets name.
func (x *App) SetOrgGroup(orgID, groupID, name, members, managers string) error {
	return x.b.SetOrgGroup(orgID, groupID, name, strings.Fields(members), strings.Fields(managers))
}

// ApproveProposal signs a proposal that OrgDetails showed.
func (x *App) ApproveProposal(orgID, proposalID string) (string, error) {
	return asJSON(x.b.ApproveProposal(orgID, proposalID))
}

// WithdrawProposal deletes a proposal at the server; with cancel no signature for it can be used later (13 QR-7).
func (x *App) WithdrawProposal(orgID, proposalID string, cancel bool) error {
	return x.b.WithdrawProposal(orgID, proposalID, cancel)
}

// ReleaseOrg releases the accounts of the waiting entries that OrgDetails showed (03 AN-4); the user asked them before.
func (x *App) ReleaseOrg(orgID string) error {
	_, err := x.b.ReleaseOrg(orgID)
	return err
}
