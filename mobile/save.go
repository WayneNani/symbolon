package mobile

import (
	"slices"

	"github.com/WayneNani/symbolon/internal/vaultapp"
)

// Saving a login from autofill (OI-89, the platform's save request after a sign-in): the app passes the target as it
// resolved it for filling (AF-2) and the values the user typed; the core derives the URL of the item from the
// checked target, so that a saved login matches exactly that target later (AF-3, AF-4) and nothing else.

// urlOf returns the URL a login for target t stores: the web origin as given (checked by autofill.Web) or
// androidapp://<package>.
func urlOf(webOrigin, appID string) (string, error) {
	t, err := targetOf(webOrigin, appID)
	if err != nil {
		return "", err
	}
	if t.IsWeb() {
		return webOrigin, nil
	}
	return "androidapp://" + t.AppID(), nil
}

// AutofillSave creates a login with title, user name and password for the target of a save request (exactly one of
// webOrigin and appID, as for AutofillCandidates) in a writable vault and returns its id.
func (x *App) AutofillSave(vaultID, webOrigin, appID, title, username, password string) (string, error) {
	u, err := urlOf(webOrigin, appID)
	if err != nil {
		return "", err
	}
	if password == "" {
		return "", vaultapp.CodeInvalid
	}
	return x.b.CreateItem(vaultID, vaultapp.ItemDraft{Type: "login", Title: title, URLs: []string{u},
		Fields: []vaultapp.DraftField{{Kind: "username", Value: &username}, {Kind: "password", Value: &password}}})
}

// AutofillUpdate replaces the password of a login that matches the target of a save request (AF-6: the same check
// as AutofillLogin; a login that does not match is CodeNotFound). Every other field keeps its value; a login without a
// password field gets one.
func (x *App) AutofillUpdate(itemID, webOrigin, appID, password string) error {
	t, err := targetOf(webOrigin, appID)
	if err != nil {
		return err
	}
	if password == "" {
		return vaultapp.CodeInvalid
	}
	cs, err := x.af.Candidates(t)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(cs, func(c vaultapp.AutofillCandidate) bool { return c.ItemID == itemID }) {
		return vaultapp.CodeNotFound
	}
	it, err := x.b.GetItem(itemID)
	if err != nil {
		return err // the item changed or the app locked in between
	}
	return x.b.UpdateItem(itemID, passwordDraft(it, password))
}

// passwordDraft is the draft of item it with the first password field set to password; concealed fields keep their
// stored values (they are not in it).
func passwordDraft(it vaultapp.ItemDetail, password string) vaultapp.ItemDraft {
	d := vaultapp.ItemDraft{Type: deref(it.Type), Title: it.Title, Notes: deref(it.Notes), URLs: it.URLs, Tags: it.Tags, SignIn: it.SignIn}
	set := false
	for _, f := range it.Fields {
		field := vaultapp.DraftField{ID: &f.ID, Kind: f.Kind, Label: f.Label, Value: f.Value}
		if !set && f.Kind == "password" {
			field.Value, set = &password, true
		}
		d.Fields = append(d.Fields, field)
	}
	if !set {
		d.Fields = append(d.Fields, vaultapp.DraftField{Kind: "password", Value: &password})
	}
	return d
}
