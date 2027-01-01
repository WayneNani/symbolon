package vaultapp

import (
	"cmp"
	"errors"
	"slices"
	"strings"

	"github.com/WayneNani/symbolon/core/autofill"
	"github.com/WayneNani/symbolon/core/items"
)

// Autofill is the narrow autofill surface of an App (spec 04 §1.2): the lookup returns only ids, titles and user
// names of the logins that match a target; the secret of one login leaves only after the user picked it, and only
// if it matches the same target again (AF-6). It is separate from Bindings, whose surface is the desktop UI
// contract; the mobile apps and the browser bridge (AP 2.4) use it. Every call counts as user activity and returns
// errors only as a Code.
type Autofill struct {
	app *App
}

// NewAutofill returns the autofill surface of an App.
func NewAutofill(a *App) *Autofill { return &Autofill{app: a} }

// AutofillCandidate is a login that matches a target: no secret value.
type AutofillCandidate struct {
	ItemID   string `json:"itemId"`
	Title    string `json:"title"`
	Username string `json:"username"`
}

// AutofillLogin is the credential of the login the user picked.
type AutofillLogin struct {
	Username string
	Password string
}

func (f *Autofill) run(fn func(s *session) error) error {
	f.app.touch()
	_, err := peek(f.app, func(s *session) (struct{}, error) { return struct{}{}, fn(s) })
	if err != nil {
		return codeOf(err)
	}
	return nil
}

// Candidates returns the live logins whose URLs match t (AF-3…AF-5), by title.
func (f *Autofill) Candidates(t autofill.Target) ([]AutofillCandidate, error) {
	out := []AutofillCandidate{}
	err := f.run(func(s *session) error {
		for _, e := range s.releasable() {
			if !fillable(e, t) {
				continue
			}
			out = append(out, AutofillCandidate{ItemID: itemID(e.key), Title: e.plain.Title,
				Username: firstField(e.plain, items.KindUsername)})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(out, func(a, b AutofillCandidate) int {
		if c := cmp.Compare(strings.ToLower(a.Title), strings.ToLower(b.Title)); c != 0 {
			return c
		}
		return cmp.Compare(a.ItemID, b.ItemID)
	})
	return out, nil
}

// Login returns the user name and password of a login the user picked, after checking again that it matches t
// (AF-6). An item that is not a live login matching t is not found.
func (f *Autofill) Login(id string, t autofill.Target) (AutofillLogin, error) {
	var l AutofillLogin
	err := f.run(func(s *session) error {
		e, err := s.fillableItem(id, t)
		if err != nil {
			return err
		}
		s.touchRecent(e.key)
		l = AutofillLogin{Username: firstField(e.plain, items.KindUsername),
			Password: firstField(e.plain, items.KindPassword)}
		return nil
	})
	return l, err
}

// fillable reports whether an indexed entry is a live, supported login that matches t (AF-5).
func fillable(e *entry, t autofill.Target) bool {
	if e.plain.Type != items.TypeLogin {
		return false // also every unsupported item, whose plaintext is empty (IT-9)
	}
	if inTrash(e) {
		return false
	}
	return t.MatchesAny(e.plain.NetworkURLs())
}

// fillableItem returns a live login matching the target again (AF-6); anything else, also a login of a stopped vault, is
// not found.
func (s *session) fillableItem(id string, t autofill.Target) (*entry, error) {
	e, err := s.releasableItem(id)
	if errors.Is(err, CodeVaultStopped) {
		return nil, CodeNotFound // it was not offered
	}
	if err != nil {
		return nil, err
	}
	if !fillable(e, t) {
		return nil, CodeNotFound
	}
	return e, nil
}

// firstField returns the value of the first field of a kind, or "".
func firstField(p *items.Plain, kind string) string {
	for _, f := range p.Fields {
		if f.Kind == kind {
			return f.Value
		}
	}
	return ""
}
