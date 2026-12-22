package mobile

import "github.com/WayneNani/symbolon/internal/vaultapp"

// Vaults of accounts the user did not accept (05 SH-11, OI-327): they are in no list, no search and no autofill. The app
// shows them apart, and the user accepts the owner after a look at the safety number, or gives the vault up.

// WaitingVault is a vault whose owner the user did not accept.
type WaitingVault struct {
	ID string
	// Kind is "account" (shared by an account), "org" (of an org this device did not join: a claim of the server) or
	// "problem" (the vault could not be checked, see Problem).
	Kind    string
	OwnerID string
	// OwnerName is the contact's name, "" for an account that is no contact: the account did not say who it is.
	OwnerName string
	// SafetyNumber is the one with the owner, to compare over another channel; "" for the other kinds.
	SafetyNumber string
	// Role is the role the vault gives this account.
	Role string
	// InUse: the vault was in use before the app asked for acceptance; Name is its name then, "" otherwise.
	InUse bool
	Name  string
	// Problem is an error code, "" without one.
	Problem string
}

// WaitingVaultList is one page of the vaults that wait. Next is the argument for the next page, "" at the end.
type WaitingVaultList struct {
	v    []WaitingVault
	Next string
}

// Len returns the number of vaults.
func (l *WaitingVaultList) Len() int { return len(l.v) }

// Get returns vault i, nil if i is out of range.
func (l *WaitingVaultList) Get(i int) *WaitingVault { return get(l.v, i) }

// WaitingVaults asks the server for the vaults that wait, page by page (after "" starts).
func (x *App) WaitingVaults(after string) (*WaitingVaultList, error) {
	p, err := x.b.GetWaitingVaults(after)
	if err != nil {
		return nil, err
	}
	return waitingVaults(p), nil
}

func waitingVaults(p vaultapp.WaitingVaults) *WaitingVaultList {
	l := &WaitingVaultList{Next: deref(p.Next)}
	for _, v := range p.Vaults {
		l.v = append(l.v, WaitingVault{ID: v.ID, Kind: v.Kind, OwnerID: v.OwnerID, OwnerName: v.OwnerName,
			SafetyNumber: v.SafetyNumber, Role: v.Role, InUse: v.InUse, Name: v.Name, Problem: deref(v.Problem)})
	}
	return l
}

// AcceptVaultOwner accepts the owner of a listed vault as a contact under name (ignored for a contact) and syncs; every
// vault of that owner is used from then on. CodeInvalid: the name is empty, has a space, "/" or "@", or is taken.
func (x *App) AcceptVaultOwner(vaultID, name string) error {
	return x.b.AcceptVaultOwner(vaultID, name)
}

// DeclineVault gives up a vault in use whose owner the user did not accept: its items leave this device.
func (x *App) DeclineVault(vaultID string) error { return x.b.DeclineVault(vaultID) }
