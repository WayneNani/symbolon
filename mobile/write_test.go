package mobile

import (
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/internal/vaultapp"
)

// personalVault returns the id of the phone's personal vault.
func (p *phone) personalVault() string {
	p.w.t.Helper()
	o, err := read[vaultapp.Overview](p.app.Overview())
	must(p.w.t, err)
	return o.Vaults[0].ID
}

// field returns the first field of kind in it.
func field(t *testing.T, it vaultapp.ItemDetail, kind string) vaultapp.FieldView {
	t.Helper()
	i := slices.IndexFunc(it.Fields, func(f vaultapp.FieldView) bool { return f.Kind == kind })
	if i < 0 {
		t.Fatalf("no %s field", kind)
	}
	return it.Fields[i]
}

// typed is a field of a draft with its value.
func typed(kind, label, value string) vaultapp.DraftField {
	return vaultapp.DraftField{Kind: kind, Label: &label, Value: &value}
}

// TestWriteTrashHistory: create, edit with a kept concealed value, history and diff with one secret value at a time,
// restore a version, trash, restore, purge.
func TestWriteTrashHistory(t *testing.T) {
	w := newWorld(t)
	p := w.phone()
	p.pair()
	vault := p.personalVault()

	pw, err := p.app.GeneratePassword()
	must(t, err)
	if len(pw) != 20 {
		t.Fatalf("password of %d characters", len(pw))
	}
	totp, none := "JBSWY3DPEHPK3PXP", ""
	ways := []vaultapp.SignInWay{{Kind: "security-key", Where: "YubiKey A"}, {Kind: "phone"}}
	id, err := p.app.CreateItem(vault, write(vaultapp.ItemDraft{Type: "login", Title: " Mail ", Notes: "first",
		URLs: []string{"https://mail.example.org", " "}, Tags: []string{"work"}, SignIn: ways, TotpSecret: &totp,
		Fields: []vaultapp.DraftField{typed("username", "", "alice"), typed("password", "", "old-secret"), typed("text", "Empty", "")}}))
	must(t, err)
	it, err := read[vaultapp.ItemDetail](p.app.Item(id))
	must(t, err)
	if it.Title != "Mail" || len(it.URLs) != 1 || it.Tags[0] != "work" || !slices.Equal(it.SignIn, ways) ||
		len(it.Fields) != 2 || it.TOTP == nil {
		t.Fatalf("created %+v", it)
	}

	// The tag and the place lead to the item.
	o, err := read[vaultapp.Overview](p.app.Overview())
	must(t, err)
	l, err := read[[]vaultapp.ItemSummary](p.app.ListItems("tag", "work", "", ""))
	must(t, err)
	if len(o.Tags) != 1 || o.Tags[0] != (vaultapp.TagCount{Name: "work", Count: 1}) || len(l) != 1 || l[0].ID != id {
		t.Fatalf("tags %+v, items %+v", o.Tags, l)
	}
	if len(o.Places) != 1 || o.Places[0] != "YubiKey A" {
		t.Fatalf("places %+v", o.Places)
	}
	ps, err := read[[]vaultapp.SignInPlace](p.app.SignInPlaces())
	must(t, err)
	if len(ps) != 1 || ps[0].Name != "YubiKey A" || len(ps[0].Items) != 1 {
		t.Fatalf("places %+v", ps)
	}
	if g := ps[0].Items[0]; g.ItemID != id || g.Title != "Mail" || g.Kinds[0] != "security-key" || g.Only {
		t.Fatalf("login of the place %+v", g)
	}

	// Edit: the password is kept without the app ever seeing it, the user name changes, the TOTP goes.
	pf := field(t, it, "password")
	kept := vaultapp.DraftField{ID: &pf.ID, Kind: pf.Kind, Label: pf.Label}
	e := vaultapp.ItemDraft{Type: "login", Title: "Mail", Notes: "second", URLs: it.URLs, TotpSecret: &none,
		Fields: []vaultapp.DraftField{typed("username", "", "bob"), kept}}
	must(t, p.app.UpdateItem(id, write(e)))
	it, err = read[vaultapp.ItemDetail](p.app.Item(id))
	must(t, err)
	if deref(field(t, it, "username").Value) != "bob" || it.TOTP != nil || deref(it.Notes) != "second" {
		t.Fatalf("edited %+v", it)
	}
	v, err := p.app.RevealField(id, field(t, it, "password").ID)
	must(t, err)
	if v != "old-secret" {
		t.Fatal("the kept password changed")
	}
	// A field id of the older revision is refused.
	wantCode(t, p.app.UpdateItem(id, write(e)), vaultapp.CodeInvalid)

	// A new password: the diff names the change but carries no value; one value at a time on request.
	e.Fields[1] = typed("password", "", "new-secret")
	must(t, p.app.UpdateItem(id, write(e)))
	h, err := read[vaultapp.ItemHistory](p.app.History(id))
	must(t, err)
	if len(h.Versions) != 3 || h.Withheld || !h.Versions[0].Current || h.Versions[2].Change != "created" ||
		len(h.Versions[0].ChangedPaths) == 0 || h.Versions[0].By != handle {
		t.Fatalf("history %+v", h)
	}
	cur, before, first := int64(h.Versions[0].Rev), int64(h.Versions[1].Rev), int64(h.Versions[2].Rev)
	diff, err := read[[]vaultapp.DiffEntry](p.app.Diff(id, before, cur))
	must(t, err)
	i := slices.IndexFunc(diff, func(e vaultapp.DiffEntry) bool { return e.Secret })
	if i < 0 || diff[i].Old != nil || diff[i].New != nil || diff[i].Path != "field" || deref(diff[i].FieldKind) != "password" ||
		diff[i].Kind != "changed" {
		t.Fatalf("diff %+v", diff)
	}
	secret := diff[i]
	old, err := p.app.RevealDiffValue(id, before, cur, secret.ID, false)
	must(t, err)
	nv, err := p.app.RevealDiffValue(id, before, cur, secret.ID, true)
	must(t, err)
	if old != "old-secret" || nv != "new-secret" {
		t.Fatal("revealed values")
	}
	full, err := read[[]vaultapp.DiffEntry](p.app.Diff(id, first, cur))
	must(t, err)
	i = slices.IndexFunc(full, func(e vaultapp.DiffEntry) bool { return e.Path == "field" && deref(e.FieldKind) == "username" })
	if i < 0 || deref(full[i].Old) != "alice" || deref(full[i].New) != "bob" || full[i].Secret {
		t.Fatalf("user name diff %+v", full)
	}
	_, err = p.app.Diff(id, -1, cur)
	wantCode(t, err, vaultapp.CodeInvalid)
	_, err = p.app.Diff(id, first, -1)
	wantCode(t, err, vaultapp.CodeInvalid)
	_, err = p.app.RevealDiffValue(id, -1, cur, secret.ID, true)
	wantCode(t, err, vaultapp.CodeInvalid)
	_, err = p.app.RevealDiffValue(id, first, cur, "99", true)
	wantCode(t, err, vaultapp.CodeNotFound)
	_, err = p.app.Diff("nope", first, cur)
	wantCode(t, err, vaultapp.CodeNotFound)

	// Restore the first version: the TOTP and the old user name come back.
	wantCode(t, p.app.RestoreVersion(id, -1), vaultapp.CodeInvalid)
	must(t, p.app.RestoreVersion(id, first))
	it, err = read[vaultapp.ItemDetail](p.app.Item(id))
	must(t, err)
	if deref(field(t, it, "username").Value) != "alice" || it.TOTP == nil {
		t.Fatalf("restored %+v", it)
	}

	// Trash, restore, trash, purge.
	_, err = p.app.TrashItems(id)
	must(t, err)
	tr, err := read[[]vaultapp.TrashedItem](p.app.ListTrash())
	must(t, err)
	if len(tr) != 1 || tr[0].ID != id || tr[0].Title != "Mail" || deref(tr[0].Type) != "login" ||
		!tr[0].Writable || tr[0].TrashedAt == "" || tr[0].PurgeAt <= tr[0].TrashedAt ||
		tr[0].VaultID != vault {
		t.Fatalf("trash %+v", tr)
	}
	_, err = p.app.History(id)
	wantCode(t, err, vaultapp.CodeNotFound)
	must(t, p.app.RestoreItem(id))
	wantCode(t, p.app.PurgeItem(id), vaultapp.CodeNotFound)
	_, err = p.app.TrashItems(id)
	must(t, err)
	must(t, p.app.PurgeItem(id))
	tr, err = read[[]vaultapp.TrashedItem](p.app.ListTrash())
	must(t, err)
	if len(tr) != 0 {
		t.Fatal("purged item still in the trash")
	}

	// Errors: no draft, an unknown vault, a type the app does not write.
	_, err = p.app.CreateItem(vault, "")
	wantCode(t, err, vaultapp.CodeInvalid)
	wantCode(t, p.app.UpdateItem(id, "{}{}"), vaultapp.CodeInvalid)
	_, err = p.app.CreateItem("nope", `{"type":"note","title":"x"}`)
	wantCode(t, err, vaultapp.CodeNotFound)
	_, err = p.app.CreateItem(vault, `{"type":"tombstone","title":"x"}`)
	wantCode(t, err, vaultapp.CodeInvalid)

	p.app.Lock()
	_, err = p.app.ListTrash()
	wantCode(t, err, vaultapp.CodeLocked)
}

// TestSettingsAndReport: the idle lock and clipboard time are stored and applied; the report counts and lists.
func TestSettingsAndReport(t *testing.T) {
	w := newWorld(t)
	w.laptop.put(login("A", "https://a.example.org", "alice", "password"),
		login("B", "https://b.example.org", "alice", "password"))
	p := w.phone()
	p.pair()
	s, err := read[vaultapp.Settings](p.app.Settings())
	must(t, err)
	if s.IdleLockMinutes != 5 || s.ClipboardSeconds != 30 {
		t.Fatalf("defaults %+v", s)
	}
	wantCode(t, p.app.SetSettings(0, 30), vaultapp.CodeInvalid)
	must(t, p.app.SetSettings(10, 60))
	s, err = read[vaultapp.Settings](p.app.Settings())
	must(t, err)
	if s.IdleLockMinutes != 10 || s.ClipboardSeconds != 60 {
		t.Fatalf("stored %+v", s)
	}
	list, err := read[[]vaultapp.ItemSummary](p.app.ListItems("all", "", "", ""))
	must(t, err)
	secs, err := p.app.CopyField(list[0].ID, *list[0].CopyFieldID)
	must(t, err)
	if secs != 60 {
		t.Fatalf("clipboard cleared after %d s", secs)
	}

	r, err := read[vaultapp.SecurityReport](p.app.SecurityReport())
	must(t, err)
	if r.Reused != 2 || r.Weak != 2 || r.BreachCheck.Status != "off" || r.RecoveryCodes.Total == 0 || r.RecoveryCodes.Remaining == 0 ||
		len(r.Findings) == 0 || r.Findings[0].Title == "" || len(r.Devices) != 2 {
		t.Fatalf("report %+v", r)
	}
	current := 0
	for i := range len(r.Devices) {
		if r.Devices[i].Current {
			current++
		}
	}
	if current != 1 {
		t.Fatalf("%d current devices", current)
	}

	p.app.Lock()
	_, err = p.app.Settings()
	wantCode(t, err, vaultapp.CodeLocked)
	wantCode(t, p.app.SetSettings(10, 60), vaultapp.CodeLocked)
	_, err = p.app.SecurityReport()
	wantCode(t, err, vaultapp.CodeLocked)
}

// TestAutofillSave: a saved login matches exactly its target; an update replaces only the password of a login that
// matches the same target.
func TestAutofillSave(t *testing.T) {
	w := newWorld(t)
	w.laptop.put(&items.Plain{Type: items.TypeLogin, Title: "Shop", URLs: []string{"https://shop.example.org"},
		SignIn: []items.SignIn{{Kind: items.SignInPush}},
		Fields: []items.Field{{Kind: items.KindUsername, Value: "alice"}, {Kind: items.KindHidden, Label: "PIN", Value: "1234"},
			{Kind: items.KindPassword, Value: "one"}, {Kind: items.KindPassword, Label: "Old", Value: "two"}}},
		&items.Plain{Type: items.TypeLogin, Title: "No password", URLs: []string{"androidapp://org.example.app"},
			Fields: []items.Field{{Kind: items.KindUsername, Value: "bob"}}})
	p := w.phone()
	p.pair()
	vault := p.personalVault()

	id, err := p.app.AutofillSave(vault, "https://new.example.org", "", "new.example.org", "carol", "s3cret")
	must(t, err)
	c, err := read[[]vaultapp.AutofillCandidate](p.app.AutofillCandidates("https://new.example.org", ""))
	must(t, err)
	if len(c) != 1 || c[0].ItemID != id || c[0].Username != "carol" {
		t.Fatalf("candidates %+v", c)
	}
	l, err := p.app.AutofillLogin(id, "https://new.example.org", "")
	must(t, err)
	if l.Password != "s3cret" {
		t.Fatal("saved password")
	}
	appID, err := p.app.AutofillSave(vault, "", "org.example.other", "Other", "", "pw")
	must(t, err)
	if _, err := p.app.AutofillLogin(appID, "", "org.example.other"); err != nil {
		t.Fatal(err)
	}
	_, err = p.app.AutofillSave(vault, "ftp://x", "", "x", "u", "pw")
	wantCode(t, err, vaultapp.CodeInvalid)
	_, err = p.app.AutofillSave(vault, "", "org.example.app", "x", "u", "")
	wantCode(t, err, vaultapp.CodeInvalid)

	// Update: the first password changes, the PIN and the second password stay.
	shop, err := read[[]vaultapp.AutofillCandidate](p.app.AutofillCandidates("https://shop.example.org", ""))
	must(t, err)
	sid := shop[0].ItemID
	it, err := read[vaultapp.ItemDetail](p.app.Item(sid))
	must(t, err)
	if len(it.SignIn) != 1 {
		t.Fatalf("ways before %+v", it.SignIn)
	}
	must(t, p.app.AutofillUpdate(sid, "https://shop.example.org", "", "three"))
	it, err = read[vaultapp.ItemDetail](p.app.Item(sid))
	must(t, err)
	if len(it.SignIn) != 1 || it.SignIn[0].Kind != "push" {
		t.Fatalf("ways after %+v", it.SignIn)
	}
	vals := []string{}
	for i := range len(it.Fields) {
		f := it.Fields[i]
		v := deref(f.Value)
		if f.Concealed {
			v, err = p.app.RevealField(sid, f.ID)
			must(t, err)
		}
		vals = append(vals, v)
	}
	if len(vals) != 4 || vals[0] != "alice" || vals[1] != "1234" || vals[2] != "three" || vals[3] != "two" {
		t.Fatalf("fields after the update %v", vals)
	}
	// A login without a password field gets one.
	other, err := read[[]vaultapp.AutofillCandidate](p.app.AutofillCandidates("", "org.example.app"))
	must(t, err)
	must(t, p.app.AutofillUpdate(other[0].ItemID, "", "org.example.app", "fresh"))
	l, err = p.app.AutofillLogin(other[0].ItemID, "", "org.example.app")
	must(t, err)
	if l.Password != "fresh" || l.Username != "bob" {
		t.Fatal("added password")
	}
	// Another target's login, an empty password, an invalid target.
	wantCode(t, p.app.AutofillUpdate(sid, "https://new.example.org", "", "x"), vaultapp.CodeNotFound)
	wantCode(t, p.app.AutofillUpdate(sid, "https://shop.example.org", "", ""), vaultapp.CodeInvalid)
	wantCode(t, p.app.AutofillUpdate(sid, "https://shop.example.org", "org.example.app", "x"), vaultapp.CodeInvalid)
	p.app.Lock()
	wantCode(t, p.app.AutofillUpdate(sid, "https://shop.example.org", "", "x"), vaultapp.CodeLocked)
}
