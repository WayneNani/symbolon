package mobile

import "github.com/WayneNani/symbolon/internal/vaultapp"

// Access for a time, access requests and the release of a waiting vault (spec/15, spec/03 AN-4), as in the desktop app;
// naming a responder for emergencies (SetUpBreakGlass) stays there.

// AccessRequest is the open request of an alert "access-request" or "breakglass-request". Hash names exactly what the alert
// showed. Until is the RFC 3339 end that was asked for, or that GrantRequest of an emergency request should give; "" for none.
type AccessRequest struct {
	VaultID   string
	RequestID string
	Hash      string
	AccountID string
	Role      string
	Until     string
	// Unmatched: an emergency request that no setup in force fits; nobody gets in by it, and only DenyRequest answers it.
	Unmatched bool
}

// GrantRequest answers a request with a grant: role "read" or "write" ("admin" without an end), until an RFC 3339 time or
// "". CodeChanged if the request is another one by now, was answered already or expired.
func (x *App) GrantRequest(vaultID, requestID, hash, role, until string) error {
	return x.b.GrantRequest(vaultID, requestID, hash, role, until)
}

// DenyRequest deletes a request.
func (x *App) DenyRequest(vaultID, requestID string) error {
	return x.b.DenyRequest(vaultID, requestID)
}

// EndBreakGlass objects to an emergency request: the account of the request does not get in, also not later, and loses an
// access that it has already: then the list holds the items it could read, as that of UnshareVault.
func (x *App) EndBreakGlass(vaultID, accountID string) (*ExposedItemList, error) {
	vs, err := x.b.EndBreakGlass(vaultID, accountID)
	if err != nil {
		return nil, err
	}
	return exposedItems(vs), nil
}

// RequestAccess asks the admins of a vault of an org for access: role "read" or "write", until an RFC 3339 time or "".
// emergency asks as somebody whom an admin named for emergencies: the access comes by itself after the waiting time.
func (x *App) RequestAccess(vaultID, role, until, reason string, emergency bool) error {
	return x.b.RequestAccess(vaultID, role, until, reason, emergency)
}

// OwnAccessRequest is an open request of the own account, as the server states it.
type OwnAccessRequest struct {
	VaultID   string
	Emergency bool
	Role      string
	Until     string
	Reason    string
	At        string
}

// OwnAccessRequestList is a list of own requests.
type OwnAccessRequestList struct{ v []OwnAccessRequest }

// Len returns the number of requests.
func (l *OwnAccessRequestList) Len() int { return len(l.v) }

// Get returns request i, nil if i is out of range.
func (l *OwnAccessRequestList) Get(i int) *OwnAccessRequest { return get(l.v, i) }

// OwnAccessRequests lists the open requests of the own account.
func (x *App) OwnAccessRequests() (*OwnAccessRequestList, error) {
	vs, err := x.b.GetOwnAccessRequests()
	if err != nil {
		return nil, err
	}
	out := make([]OwnAccessRequest, 0, len(vs))
	for _, v := range vs {
		out = append(out, OwnAccessRequest{VaultID: v.VaultID, Emergency: v.Emergency, Role: v.Role, Until: deref(v.Until),
			Reason: v.Reason, At: deref(v.At)})
	}
	return &OwnAccessRequestList{v: out}, nil
}

// VaultRelease is what the release of a waiting vault accepts: Entries are changes to who holds it, Changes those to its
// items, New of them seen here for the first time. Not Allowed: another admin has to release it.
type VaultRelease struct {
	Accounts *StringList
	Entries  *WaitingChangeList
	Changes  *WaitingChangeList
	New      int64
	Allowed  bool
}

// VaultRelease shows what the release of the vault of an alert "vault-waits" accepts.
func (x *App) VaultRelease(alertID string) (*VaultRelease, error) {
	v, err := x.b.GetVaultRelease(alertID)
	if err != nil {
		return nil, err
	}
	return vaultRelease(v), nil
}

func vaultRelease(v vaultapp.VaultReleaseView) *VaultRelease {
	entries := make([]WaitingChange, 0, len(v.Entries))
	for _, e := range v.Entries {
		entries = append(entries, WaitingChange{Seq: int64(e.Seq), Account: e.Account, Type: e.Type}) //nolint:gosec // G115: the length of a log
	}
	return &VaultRelease{Accounts: stringList(v.Accounts), Entries: &WaitingChangeList{v: entries}, Changes: waitingChanges(v.Changes),
		New: int64(v.New), Allowed: v.Allowed} //nolint:gosec // G115: the length of a chain
}

// ReleaseVault releases the accounts that VaultRelease showed. CodeChanged if something came after that.
func (x *App) ReleaseVault(alertID string) error { return x.b.ReleaseVault(alertID) }
