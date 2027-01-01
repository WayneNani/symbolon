package mobile

// The IdP login of an org (spec/24 IP-8b, OI-250): the app opens the authorization URL in a Custom Tab or the
// browser and passes the redirect that Android hands to it (a verified app link to the app's redirect URI) to
// FinishIdPLogin. The core checks the callback, exchanges the code, verifies the ID token, presents it and records
// the login. Until then, and after every error, the org's vaults stay refused (IP-17).

// IdPOrgs lists the orgs whose policy requires an IdP login, with this device's login.
func (x *App) IdPOrgs() (string, error) { return asJSON(x.m.ListIdPOrgs()) }

// StartIdPLogin prepares the login of an org with the app's redirect URI (an https URL whose host verifies the app,
// spec/24 IP-8b) and returns the authorization URL to open in the browser.
func (x *App) StartIdPLogin(orgID, redirectURI string) (string, error) {
	return x.m.StartIdPLogin(orgID, redirectURI)
}

// FinishIdPLogin takes the redirect Android handed to the app. CodeIntegrity for a callback that is not one of the
// waiting login (it keeps waiting) or a token that fails the check, CodeCancelled when the IdP ended the login or it
// expired, CodeNotFound when no login waits, CodeUnavailable when the IdP is not reachable.
func (x *App) FinishIdPLogin(callback string) (string, error) {
	return asJSON(x.m.FinishIdPLogin(callback))
}

// CancelIdPLogin forgets a login that waits for its redirect.
func (x *App) CancelIdPLogin() error { return x.m.CancelIdPLogin() }
