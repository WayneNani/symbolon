package mobile

// Access for a time, access requests and the release of a waiting vault (spec/15, spec/03 AN-4), as in the desktop app;
// naming a responder for emergencies (SetUpBreakGlass) stays there.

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
func (x *App) EndBreakGlass(vaultID, accountID string) (string, error) {
	return asJSON(x.b.EndBreakGlass(vaultID, accountID))
}

// RequestAccess asks the admins of a vault of an org for access: role "read" or "write", until an RFC 3339 time or "".
// emergency asks as somebody whom an admin named for emergencies: the access comes by itself after the waiting time.
func (x *App) RequestAccess(vaultID, role, until, reason string, emergency bool) error {
	return x.b.RequestAccess(vaultID, role, until, reason, emergency)
}

// OwnAccessRequests lists the open requests of the own account.
func (x *App) OwnAccessRequests() (string, error) { return asJSON(x.b.GetOwnAccessRequests()) }

// VaultRelease shows what the release of the vault of an alert "vault-waits" accepts.
func (x *App) VaultRelease(alertID string) (string, error) {
	return asJSON(x.b.GetVaultRelease(alertID))
}

// ReleaseVault releases the accounts that VaultRelease showed. CodeChanged if something came after that.
func (x *App) ReleaseVault(alertID string) error { return x.b.ReleaseVault(alertID) }
