package mobile

import (
	"testing"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/internal/vaultapp"
)

// personalVault returns the id of the phone's personal vault.
func (p *phone) personalVault() string {
	p.w.t.Helper()
	o, err := p.app.Overview()
	must(p.w.t, err)
	return o.Vaults.Get(0).ID
}

// field returns the first field of kind in it.
func field(t *testing.T, it *Item, kind string) *Field {
	t.Helper()
	for i := range it.Fields.Len() {
		if f := it.Fields.Get(i); f.Kind == kind {
			return f
		}
	}
	t.Fatalf("no %s field", kind)
	return nil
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
	d := NewItemDraft("login", " Mail ", "first")
	d.AddURL("https://mail.example.org")
	d.AddURL(" ")
	d.AddTag("work")
	d.AddSignIn("security-key", "YubiKey A")
	d.AddSignIn("phone", "")
	d.AddField("username", "", "alice")
	d.AddField("password", "", "old-secret")
	d.AddField("text", "Empty", "")
	d.SetTotpSecret("JBSWY3DPEHPK3PXP")
	id, err := p.app.CreateItem(vault, d)
	must(t, err)
	it, err := p.app.Item(id)
	must(t, err)
	if it.Title != "Mail" || it.URLs.Len() != 1 || it.Tags.Get(0) != "work" || it.SignIn.Len() != 2 ||
		*it.SignIn.Get(0) != (SignIn{Kind: "security-key", Where: "YubiKey A"}) || it.Fields.Len() != 2 || !it.HasTotp {
		t.Fatalf("created %+v", it)
	}

	// The tag and the place lead to the item.
	o, err := p.app.Overview()
	must(t, err)
	l, err := p.app.ListItems("tag", "work", "", "")
	must(t, err)
	if o.Tags.Len() != 1 || *o.Tags.Get(0) != (Tag{Name: "work", Count: 1}) || l.Len() != 1 || l.Get(0).ID != id {
		t.Fatalf("tags %+v, items %+v", o.Tags, l)
	}
	if o.Places.Len() != 1 || o.Places.Get(0) != "YubiKey A" {
		t.Fatalf("places %+v", o.Places)
	}
	ps, err := p.app.SignInPlaces()
	must(t, err)
	if ps.Len() != 1 || ps.Get(0).Name != "YubiKey A" || ps.Get(0).Len() != 1 {
		t.Fatalf("places %+v", ps)
	}
	if g := ps.Get(0).Get(0); g.ItemID != id || g.Title != "Mail" || g.Kinds.Get(0) != "security-key" || g.Only {
		t.Fatalf("login of the place %+v", g)
	}

	// Edit: the password is kept without the app ever seeing it, the user name changes, the TOTP goes.
	pf := field(t, it, "password")
	e := NewItemDraft("login", "Mail", "second")
	e.AddURL("https://mail.example.org")
	e.AddField("username", "", "bob")
	e.KeepField(pf.ID, pf.Kind, pf.Label)
	e.SetTotpSecret("")
	must(t, p.app.UpdateItem(id, e))
	it, err = p.app.Item(id)
	must(t, err)
	if field(t, it, "username").Value != "bob" || it.HasTotp || it.Notes != "second" {
		t.Fatalf("edited %+v", it)
	}
	v, err := p.app.RevealField(id, field(t, it, "password").ID)
	must(t, err)
	if v != "old-secret" {
		t.Fatal("the kept password changed")
	}
	// A field id of the older revision is refused.
	stale := NewItemDraft("login", "Mail", "")
	stale.KeepField(pf.ID, pf.Kind, pf.Label)
	wantCode(t, p.app.UpdateItem(id, stale), vaultapp.CodeInvalid)

	// A new password: the diff names the change but carries no value; one value at a time on request.
	n := NewItemDraft("login", "Mail", "second")
	n.AddURL("https://mail.example.org")
	n.AddField("username", "", "bob")
	n.AddField("password", "", "new-secret")
	must(t, p.app.UpdateItem(id, n))
	h, err := p.app.History(id)
	must(t, err)
	if h.Versions.Len() != 3 || h.Withheld || !h.Versions.Get(0).Current || h.Versions.Get(2).Change != "created" ||
		h.Versions.Get(0).ChangedPaths.Len() == 0 || h.Versions.Get(0).By != handle {
		t.Fatalf("history %+v", h.Versions.v)
	}
	cur, first := h.Versions.Get(0).Rev, h.Versions.Get(2).Rev
	diff, err := p.app.Diff(id, h.Versions.Get(1).Rev, cur)
	must(t, err)
	var secret *DiffEntry
	for i := range diff.Len() {
		if e := diff.Get(i); e.Secret {
			secret = e
		}
	}
	if secret == nil || secret.Old != "" || secret.New != "" || secret.Path != "field" || secret.FieldKind != "password" ||
		secret.Kind != "changed" {
		t.Fatalf("diff %+v", diff.v)
	}
	old, err := p.app.RevealDiffValue(id, h.Versions.Get(1).Rev, cur, secret.ID, false)
	must(t, err)
	nv, err := p.app.RevealDiffValue(id, h.Versions.Get(1).Rev, cur, secret.ID, true)
	must(t, err)
	if old != "old-secret" || nv != "new-secret" {
		t.Fatal("revealed values")
	}
	full, err := p.app.Diff(id, first, cur)
	must(t, err)
	var user *DiffEntry
	for i := range full.Len() {
		if e := full.Get(i); e.Path == "field" && e.FieldKind == "username" {
			user = e
		}
	}
	if user == nil || user.Old != "alice" || user.New != "bob" || user.Secret {
		t.Fatalf("user name diff %+v", full.v)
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
	it, err = p.app.Item(id)
	must(t, err)
	if field(t, it, "username").Value != "alice" || !it.HasTotp {
		t.Fatalf("restored %+v", it)
	}

	// Trash, restore, trash, purge.
	must(t, p.app.MoveToTrash(id))
	tr, err := p.app.ListTrash()
	must(t, err)
	if tr.Len() != 1 || tr.Get(0).ID != id || tr.Get(0).Title != "Mail" || tr.Get(0).Type != "login" ||
		!tr.Get(0).Writable || tr.Get(0).TrashedAt == "" || tr.Get(0).PurgeAt <= tr.Get(0).TrashedAt ||
		tr.Get(0).VaultID != vault {
		t.Fatalf("trash %+v", tr.v)
	}
	_, err = p.app.History(id)
	wantCode(t, err, vaultapp.CodeNotFound)
	must(t, p.app.RestoreItem(id))
	wantCode(t, p.app.PurgeItem(id), vaultapp.CodeNotFound)
	must(t, p.app.MoveToTrash(id))
	must(t, p.app.PurgeItem(id))
	tr, err = p.app.ListTrash()
	must(t, err)
	if tr.Len() != 0 {
		t.Fatal("purged item still in the trash")
	}

	// Errors: no draft, an unknown vault, a type the app does not write.
	_, err = p.app.CreateItem(vault, nil)
	wantCode(t, err, vaultapp.CodeInvalid)
	wantCode(t, p.app.UpdateItem(id, nil), vaultapp.CodeInvalid)
	_, err = p.app.CreateItem("nope", NewItemDraft("note", "x", ""))
	wantCode(t, err, vaultapp.CodeNotFound)
	_, err = p.app.CreateItem(vault, NewItemDraft("tombstone", "x", ""))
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
	s, err := p.app.Settings()
	must(t, err)
	if s.IdleLockMinutes != 5 || s.ClipboardSeconds != 30 {
		t.Fatalf("defaults %+v", s)
	}
	wantCode(t, p.app.SetSettings(0, 30), vaultapp.CodeInvalid)
	must(t, p.app.SetSettings(10, 60))
	s, err = p.app.Settings()
	must(t, err)
	if s.IdleLockMinutes != 10 || s.ClipboardSeconds != 60 {
		t.Fatalf("stored %+v", s)
	}
	list, err := p.app.ListItems("all", "", "", "")
	must(t, err)
	secs, err := p.app.CopyField(list.Get(0).ID, list.Get(0).CopyFieldID)
	must(t, err)
	if secs != 60 {
		t.Fatalf("clipboard cleared after %d s", secs)
	}

	r, err := p.app.SecurityReport()
	must(t, err)
	if r.Reused != 2 || r.Weak != 2 || r.BreachStatus != "off" || r.RecoveryTotal == 0 || r.RecoveryRemaining == 0 ||
		r.Findings.Len() == 0 || r.Findings.Get(0).Title == "" || r.Devices.Len() != 2 {
		t.Fatalf("report %+v", r)
	}
	current := 0
	for i := range r.Devices.Len() {
		if r.Devices.Get(i).Current {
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
	c, err := p.app.AutofillCandidates("https://new.example.org", "")
	must(t, err)
	if c.Len() != 1 || c.Get(0).ItemID != id || c.Get(0).Username != "carol" {
		t.Fatalf("candidates %+v", c.v)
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
	shop, err := p.app.AutofillCandidates("https://shop.example.org", "")
	must(t, err)
	sid := shop.Get(0).ItemID
	it, err := p.app.Item(sid)
	must(t, err)
	if it.SignIn.Len() != 1 {
		t.Fatalf("ways before %+v", it.SignIn)
	}
	must(t, p.app.AutofillUpdate(sid, "https://shop.example.org", "", "three"))
	it, err = p.app.Item(sid)
	must(t, err)
	if it.SignIn.Len() != 1 || it.SignIn.Get(0).Kind != "push" {
		t.Fatalf("ways after %+v", it.SignIn)
	}
	vals := []string{}
	for i := range it.Fields.Len() {
		f := it.Fields.Get(i)
		v := f.Value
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
	other, err := p.app.AutofillCandidates("", "org.example.app")
	must(t, err)
	must(t, p.app.AutofillUpdate(other.Get(0).ItemID, "", "org.example.app", "fresh"))
	l, err = p.app.AutofillLogin(other.Get(0).ItemID, "", "org.example.app")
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

func TestNewListsOutOfRange(t *testing.T) {
	if (&TrashList{}).Get(0) != nil || (&VersionList{}).Get(0) != nil || (&DiffList{}).Get(0) != nil ||
		(&FindingList{}).Get(0) != nil || (&DeviceList{}).Get(0) != nil || (&WitnessList{}).Get(0) != nil ||
		(&ChangeList{}).Get(0) != nil {
		t.Fatal("an element out of range")
	}
	if _, err := draftOf(nil); err != vaultapp.CodeInvalid {
		t.Fatal(err)
	}
}
