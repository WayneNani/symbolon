package mobile

import "strings"

// What the user does when the server shows something else than this device knows (spec/03 FR-4 to FR-8, spec/28 W-B), as in the
// desktop app.

// AccountFork compares both versions of the account since they part, after an alert "account-fork".
func (x *App) AccountFork() (string, error) { return asJSON(x.b.GetAccountFork()) }

// AcceptAccountFork follows the version of the server that AccountFork showed. CodeChanged if it is another one by now.
func (x *App) AcceptAccountFork() error { return x.b.AcceptAccountFork() }

// ResolveAccountFork cleans up the version of the server that AccountFork showed with a recovery code: it removes the signers with
// these ids (separated by spaces) and changes every key of the account.
func (x *App) ResolveAccountFork(code, signerIDs string) error {
	return x.b.ResolveAccountFork(code, strings.Fields(signerIDs))
}

// Reupload uploads the changes again that the server lost with an older backup (alert "server-behind"), and syncs.
func (x *App) Reupload() (string, error) { return asJSON(x.b.Reupload()) }

// LogFork compares both versions of the vault or organisation of an alert "log-fork".
func (x *App) LogFork(alertID string) (string, error) { return asJSON(x.b.GetLogFork(alertID)) }

// AcceptLogFork follows the version of the server that LogFork showed, if an admin resolved the fork.
func (x *App) AcceptLogFork(alertID string) error { return x.b.AcceptLogFork(alertID) }

// ResolveLogFork keeps the version of the server that LogFork showed and takes over the restrictions of this device's.
func (x *App) ResolveLogFork(alertID string) (string, error) {
	return asJSON(x.b.ResolveLogFork(alertID))
}
