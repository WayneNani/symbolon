package mobile

// The IdP login of an org (spec/24 IP-8b, OI-250): the app opens the authorization URL in a Custom Tab or the
// browser and passes the redirect that Android hands to it (a verified app link to the app's redirect URI) to
// FinishIdPLogin. The core checks the callback, exchanges the code, verifies the ID token, presents it and records
// the login. Until then, and after every error, the org's vaults stay refused (IP-17).

// IdPOrg is an org whose policy requires an IdP login.
type IdPOrg struct {
	OrgID  string
	Name   string
	Issuer string
	// ValidUntil is the RFC 3339 end of this device's recorded login, "" without one.
	ValidUntil string
	// Valid is set while the recorded login satisfies the policy.
	Valid bool
}

// IdPOrgList is a list of orgs.
type IdPOrgList struct{ v []IdPOrg }

// Len returns the number of orgs.
func (l *IdPOrgList) Len() int { return len(l.v) }

// Get returns org i, nil if i is out of range.
func (l *IdPOrgList) Get(i int) *IdPOrg { return get(l.v, i) }

// IdPOrgs lists the orgs whose policy requires an IdP login, with this device's login.
func (x *App) IdPOrgs() (*IdPOrgList, error) {
	orgs, err := x.m.ListIdPOrgs()
	if err != nil {
		return nil, err
	}
	out := make([]IdPOrg, 0, len(orgs))
	for _, o := range orgs {
		out = append(out, IdPOrg{OrgID: o.OrgID, Name: o.Name, Issuer: o.Issuer, ValidUntil: deref(o.ValidUntil),
			Valid: o.Valid})
	}
	return &IdPOrgList{v: out}, nil
}

// StartIdPLogin prepares the login of an org with the app's redirect URI (an https URL whose host verifies the app,
// spec/24 IP-8b) and returns the authorization URL to open in the browser.
func (x *App) StartIdPLogin(orgID, redirectURI string) (string, error) {
	return x.m.StartIdPLogin(orgID, redirectURI)
}

// IdPLoginResult is the outcome of a login.
type IdPLoginResult struct {
	ValidUntil string
	// Enforced is false when the server has no mirror of the policy yet and this account cannot set it (IP-15).
	Enforced bool
	// SubjectChanged is set when the IdP account differs from the one of this device's previous login (IP-17).
	SubjectChanged bool
}

// FinishIdPLogin takes the redirect Android handed to the app. CodeIntegrity for a callback that is not one of the
// waiting login (it keeps waiting) or a token that fails the check, CodeCancelled when the IdP ended the login or it
// expired, CodeNotFound when no login waits, CodeUnavailable when the IdP is not reachable.
func (x *App) FinishIdPLogin(callback string) (*IdPLoginResult, error) {
	r, err := x.m.FinishIdPLogin(callback)
	if err != nil {
		return nil, err
	}
	return &IdPLoginResult{ValidUntil: r.ValidUntil, Enforced: r.Enforced, SubjectChanged: r.SubjectChanged}, nil
}

// CancelIdPLogin forgets a login that waits for its redirect.
func (x *App) CancelIdPLogin() error { return x.m.CancelIdPLogin() }
