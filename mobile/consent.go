package mobile

// Vaults of accounts the user did not accept (05 SH-11, OI-327): they are in no list, no search and no autofill. The app
// shows them apart, and the user accepts the owner after a look at the safety number.

// WaitingVaults asks the server for the vaults that wait, page by page (after "" starts, then next of the page before).
func (x *App) WaitingVaults(after string) (string, error) { return asJSON(x.b.GetWaitingVaults(after)) }

// AcceptVaultOwner accepts the owner of a listed vault as a contact under name (ignored for a contact) and syncs; every
// vault of that owner is used from then on. CodeInvalid: the name is empty, has a space, "/" or "@", or is taken.
func (x *App) AcceptVaultOwner(vaultID, name string) error {
	return x.b.AcceptVaultOwner(vaultID, name)
}
