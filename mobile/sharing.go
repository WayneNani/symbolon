package mobile

import (
	"strings"

	"github.com/WayneNani/symbolon/internal/vaultapp"
)

// Vaults, contacts and sharing (05 §8, §9): creating a vault, who holds it, granting and revoking, the server's access
// records, and the safety numbers of the contacts. The operations are those of the desktop app (internal/vaultapp).

// Contact is an account this device pinned (02 PN-1). Pin is "verified", "tofu" or "seen"; Verified is the RFC 3339 time
// of the comparison, "" without one; SafetyNumber has 12 groups of 5 digits.
type Contact struct {
	ID           string
	Name         string
	Pin          string
	Verified     string
	SafetyNumber string
}

// ContactList is a list of contacts.
type ContactList struct{ v []Contact }

// Len returns the number of contacts.
func (l *ContactList) Len() int { return len(l.v) }

// Get returns contact i, nil if i is out of range.
func (l *ContactList) Get(i int) *Contact { return get(l.v, i) }

func contact(c vaultapp.ContactView) Contact {
	return Contact{ID: c.AccountID, Name: c.Name, Pin: c.Pin, Verified: deref(c.Verified), SafetyNumber: c.SafetyNumber}
}

// Contacts lists the pinned accounts, by name.
func (x *App) Contacts() (*ContactList, error) {
	vs, err := x.b.ListContacts()
	if err != nil {
		return nil, err
	}
	out := make([]Contact, 0, len(vs))
	for _, v := range vs {
		out = append(out, contact(v))
	}
	return &ContactList{v: out}, nil
}

// AddContact makes the account with this name at the own server a contact. CodeNotFound or CodeInvalid: the server shows
// no such account to this one; CodeKeyChanged: its key changed.
func (x *App) AddContact(handle string) (*Contact, error) {
	v, err := x.b.AddContact(handle)
	if err != nil {
		return nil, err
	}
	c := contact(v)
	return &c, nil
}

// VerifyContact marks a contact verified if the number it read out equals the safety number; CodeInvalid if it differs.
func (x *App) VerifyContact(accountID, safetyNumber string) error {
	return x.b.VerifyContact(accountID, safetyNumber)
}

// ContactCheck compares what the server shows for a contact with the pin (13 AV-7b). Status is "current", "key-changed",
// "forked" or "uncomparable"; ServedSafetyNumber is the number of the key the server shows, "" unless it differs.
// Resolution is the hash of the entry that resolves a fork, "" without one, ForkSeq the entry where the logs part.
type ContactCheck struct {
	Status             string
	ServedSafetyNumber string
	ForkSeq            int64
	Resolution         string
	ResolutionSeq      int64
}

// CheckContact asks the server for the contact's log.
func (x *App) CheckContact(accountID string) (*ContactCheck, error) {
	v, err := x.b.CheckContact(accountID)
	if err != nil {
		return nil, err
	}
	return contactCheck(v), nil
}

func contactCheck(v vaultapp.ContactCheck) *ContactCheck {
	out := &ContactCheck{Status: v.Status, ServedSafetyNumber: deref(v.ServedSafetyNumber)}
	if f := v.Fork; f != nil {
		out.ForkSeq = int64(f.Seq) //nolint:gosec // G115: the length of a log
		if r := f.Resolution; r != nil {
			out.Resolution, out.ResolutionSeq = r.Hash, int64(r.Seq) //nolint:gosec // G115: the length of a log
		}
	}
	return out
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

// VaultMember is another account that holds a vault, or a contact that can be added (Role is "" then). Role is "read",
// "write" or "admin", Until the RFC 3339 end of a temporary grant, "" for a permanent one.
type VaultMember struct {
	ID    string
	Name  string
	Pin   string
	Role  string
	Until string
}

// VaultMemberList is a list of accounts.
type VaultMemberList struct{ v []VaultMember }

// Len returns the number of accounts.
func (l *VaultMemberList) Len() int { return len(l.v) }

// Get returns account i, nil if i is out of range.
func (l *VaultMemberList) Get(i int) *VaultMember { return get(l.v, i) }

// VaultGroup is a group of an org; People are its members without the own account, Holding the ids of those that hold the
// vault.
type VaultGroup struct {
	OrgID   string
	GroupID string
	Name    string
	Org     string
	People  *VaultMemberList
	Holding *StringList
}

// VaultGroupList is a list of groups.
type VaultGroupList struct{ v []VaultGroup }

// Len returns the number of groups.
func (l *VaultGroupList) Len() int { return len(l.v) }

// Get returns group i, nil if i is out of range.
func (l *VaultGroupList) Get(i int) *VaultGroup { return get(l.v, i) }

// VaultAccess is who holds a vault. Owner is "" for a vault of the own account; Manage allows changes; Machines counts the
// machines that read it (while there are any, no account can be added); Candidates can be added. OfOrg: an org owns it, so
// that its members can ask for access with the vault's id.
type VaultAccess struct {
	Name       string
	Owner      string
	Manage     bool
	Role       string
	Machines   int
	Members    *VaultMemberList
	Candidates *VaultMemberList
	Groups     *VaultGroupList
	OfOrg      bool
}

// VaultAccess describes who holds a vault.
func (x *App) VaultAccess(vaultID string) (*VaultAccess, error) {
	v, err := x.b.GetVaultAccess(vaultID)
	if err != nil {
		return nil, err
	}
	members := make([]VaultMember, 0, len(v.Members))
	for _, m := range v.Members {
		members = append(members, VaultMember{ID: m.AccountID, Name: m.Name, Pin: m.Pin, Role: m.Role, Until: deref(m.Until)})
	}
	groups := make([]VaultGroup, 0, len(v.Groups))
	for _, g := range v.Groups {
		groups = append(groups, VaultGroup{OrgID: g.OrgID, GroupID: g.GroupID, Name: g.Name, Org: g.Org, People: persons(g.People),
			Holding: stringList(g.Holding)})
	}
	return &VaultAccess{Name: v.Name, Owner: v.Owner, Manage: v.Manage, Role: v.Role,
		Machines: v.Machines, Members: &VaultMemberList{v: members}, Candidates: persons(v.Candidates),
		Groups: &VaultGroupList{v: groups}, OfOrg: v.OfOrg}, nil
}

func persons(ps []vaultapp.VaultPerson) *VaultMemberList {
	out := make([]VaultMember, 0, len(ps))
	for _, p := range ps {
		out = append(out, VaultMember{ID: p.AccountID, Name: p.Name, Pin: p.Pin})
	}
	return &VaultMemberList{v: out}
}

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

// RemovalPreview is what a removal accepts beside it (05 RV-9): the changes of the removed accounts that wait for a
// confirmation. Unknown: whether there are any could not be determined.
type RemovalPreview struct {
	Changes *WaitingChangeList
	Unknown bool
}

// WaitingChange is a change of Account that waits for its author.
type WaitingChange struct {
	Seq     int64
	Account string
	// Type is the kind of an entry about who holds the vault, for example "set-role"; "" for a change to its items.
	Type string
}

// WaitingChangeList is a list of waiting changes.
type WaitingChangeList struct{ v []WaitingChange }

// Len returns the number of changes.
func (l *WaitingChangeList) Len() int { return len(l.v) }

// Get returns change i, nil if i is out of range.
func (l *WaitingChangeList) Get(i int) *WaitingChange { return get(l.v, i) }

// PreviewUnshare shows what the removal of accounts (ids separated by spaces) from a vault accepts beside it.
func (x *App) PreviewUnshare(vaultID string, accountIDs string) (*RemovalPreview, error) {
	v, err := x.b.PreviewUnshare(vaultID, strings.Fields(accountIDs))
	if err != nil {
		return nil, err
	}
	return &RemovalPreview{Changes: waitingChanges(v.Changes), Unknown: v.Unknown}, nil
}

func waitingChanges(cs []vaultapp.WaitingChange) *WaitingChangeList {
	out := make([]WaitingChange, 0, len(cs))
	for _, c := range cs {
		out = append(out, WaitingChange{Seq: int64(c.Seq), Account: c.Account}) //nolint:gosec // G115: the length of a log
	}
	return &WaitingChangeList{v: out}
}

// ExposedItem is an item that a removed account could read; KeyType, Fingerprint and Line (of authorized_keys) describe the
// key of an SSH key item.
type ExposedItem struct {
	Title       string
	Type        string
	KeyType     string
	Fingerprint string
	Line        string
}

// ExposedItemList is a list of exposed items.
type ExposedItemList struct{ v []ExposedItem }

// Len returns the number of items.
func (l *ExposedItemList) Len() int { return len(l.v) }

// Get returns item i, nil if i is out of range.
func (l *ExposedItemList) Get(i int) *ExposedItem { return get(l.v, i) }

// UnshareVault removes accounts (ids separated by spaces) from a vault, changes its key and returns the items they could read.
func (x *App) UnshareVault(vaultID string, accountIDs string) (*ExposedItemList, error) {
	vs, err := x.b.UnshareVault(vaultID, strings.Fields(accountIDs))
	if err != nil {
		return nil, err
	}
	return exposedItems(vs), nil
}

func exposedItems(vs []vaultapp.ExposedItem) *ExposedItemList {
	out := make([]ExposedItem, 0, len(vs))
	for _, v := range vs {
		out = append(out, ExposedItem(v))
	}
	return &ExposedItemList{v: out}
}

// VaultRead is an access record of the server, which nobody can check. Who names the account, or a machine by its short id;
// Kind is "item", "vault-envelope", "machine-envelope", "attachment-chunk" or "unknown", Title the item's title.
type VaultRead struct {
	At      string
	Who     string
	Machine bool
	Kind    string
	Title   string
}

// VaultReadList is a list of access records.
type VaultReadList struct{ v []VaultRead }

// Len returns the number of records.
func (l *VaultReadList) Len() int { return len(l.v) }

// Get returns record i, nil if i is out of range.
func (l *VaultReadList) Get(i int) *VaultRead { return get(l.v, i) }

// VaultReads lists the newest access records of a vault, newest first; only its admins may read them (CodeInvalid).
func (x *App) VaultReads(vaultID string) (*VaultReadList, error) {
	vs, err := x.b.GetVaultReads(vaultID)
	if err != nil {
		return nil, err
	}
	out := make([]VaultRead, 0, len(vs))
	for _, v := range vs {
		out = append(out, VaultRead(v))
	}
	return &VaultReadList{v: out}, nil
}
