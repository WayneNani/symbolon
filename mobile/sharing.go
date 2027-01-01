package mobile

import "strings"

// Vaults, contacts and sharing (05 §8, §9): creating a vault, who holds it, granting and revoking, the server's access
// records, and the safety numbers of the contacts. The operations are those of the desktop app (internal/vaultapp).

// Contacts lists the pinned accounts, by name.
func (x *App) Contacts() (string, error) { return asJSON(x.b.ListContacts()) }

// AddContact makes the account with this name at the own server a contact. CodeNotFound or CodeInvalid: the server shows
// no such account to this one; CodeKeyChanged: its key changed.
func (x *App) AddContact(handle string) (string, error) { return asJSON(x.b.AddContact(handle)) }

// VerifyContact marks a contact verified if the number it read out equals the safety number; CodeInvalid if it differs.
func (x *App) VerifyContact(accountID, safetyNumber string) error {
	return x.b.VerifyContact(accountID, safetyNumber)
}

// CheckContact asks the server for the contact's log and compares it with the pin (13 AV-7b).
func (x *App) CheckContact(accountID string) (string, error) {
	return asJSON(x.b.CheckContact(accountID))
}

// AcceptKeyChange pins the key the server shows, once the user compared its safety number with the contact (02 PN-3).
func (x *App) AcceptKeyChange(accountID, safetyNumber string) error {
	return x.b.AcceptKeyChange(accountID, safetyNumber)
}

// AcceptContactResolution moves the pin to the resolution of a fork that CheckContact showed (03 FR-12).
func (x *App) AcceptContactResolution(accountID, resolution string) error {
	return x.b.AcceptContactResolution(accountID, resolution)
}

// CreateVault creates a vault and returns its id: kind "shared" for items or "secrets" for programs. CodeNameTaken for a
// name that is not allowed or taken. A vault of an org is created on the desktop.
func (x *App) CreateVault(name, kind string) (string, error) { return x.b.CreateVault(name, kind, "") }

// VaultAccess describes who holds a vault and who can be added.
func (x *App) VaultAccess(vaultID string) (string, error) { return asJSON(x.b.GetVaultAccess(vaultID)) }

// ShareVault grants a vault to a contact: role "read", "write" or "admin", until an RFC 3339 time or "" for no end
// ("admin" has none). CodeChanged if the contact holds it already.
func (x *App) ShareVault(vaultID, accountID, role, until string) error {
	return x.b.ShareVault(vaultID, accountID, role, until)
}

// ShareVaultWithGroup grants a vault to the members of a group who do not hold it yet; accountIDs are the ids of the members
// the user saw, separated by spaces. CodeChanged if the group has another one by now.
func (x *App) ShareVaultWithGroup(vaultID, orgID, groupID, accountIDs, role string) error {
	return x.b.ShareVaultWithGroup(vaultID, orgID, groupID, strings.Fields(accountIDs), role)
}

// PreviewUnshare shows what the removal of accounts (ids separated by spaces) from a vault accepts beside it (05 RV-9).
func (x *App) PreviewUnshare(vaultID string, accountIDs string) (string, error) {
	return asJSON(x.b.PreviewUnshare(vaultID, strings.Fields(accountIDs)))
}

// UnshareVault removes accounts (ids separated by spaces) from a vault, changes its key and returns the items they could read.
func (x *App) UnshareVault(vaultID string, accountIDs string) (string, error) {
	return asJSON(x.b.UnshareVault(vaultID, strings.Fields(accountIDs)))
}

// VaultReads lists the newest access records of a vault, newest first, which nobody can check; only its admins may read them
// (CodeInvalid).
func (x *App) VaultReads(vaultID string) (string, error) { return asJSON(x.b.GetVaultReads(vaultID)) }
