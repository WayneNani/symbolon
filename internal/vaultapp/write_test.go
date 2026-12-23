package vaultapp

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/account"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

func login(title, user, pw string) ItemDraft {
	return ItemDraft{Type: "login", Title: title, URLs: []string{" https://a.example.org ", ""},
		Fields: []DraftField{{Kind: "username", Value: ptr(user)}, {Kind: "password", Value: ptr(pw)},
			{Kind: "text", Label: ptr(" Notiz "), Value: ptr("")}},
		Tags: []string{" x ", ""}, TotpSecret: ptr("JBSW Y3DP-EHPK 3PXP")}
}

func TestCreateUpdateItem(t *testing.T) {
	w, x := paired(t)
	ov, err := x.b.GetOverview()
	must(t, err)
	pv := ov.Vaults[0].ID
	id, err := x.b.CreateItem(pv, login("Bank", "alice", "s3cret-Passw0rd-long-enough"))
	must(t, err)
	d, err := x.b.GetItem(id)
	must(t, err)
	if d.Title != "Bank" || len(d.Fields) != 2 || !slices.Equal(d.URLs, []string{"https://a.example.org"}) ||
		!slices.Equal(d.Tags, []string{"x"}) || d.TOTP == nil {
		t.Fatalf("created %+v", d)
	}
	// The phone sees the item (it went through the server, signed by the account).
	_, err = w.phone.eng.SyncVault(w.ctx, w.phone.personal())
	must(t, err)
	k, _ := parseItemID(id)
	rev, err := w.phone.eng.Open(k.vault, k.item)
	must(t, err)
	p, err := rev.Plain()
	must(t, err)
	if p.PwChanged != w.now() || p.TOTP == nil || string(p.TOTP.Secret) != "Hello!\xde\xad\xbe\xef" {
		t.Fatalf("phone sees %+v", p)
	}

	// Update: the concealed password is kept when the draft leaves it out, a new user name replaces the old one,
	// the TOTP secret is kept (nil) and pw_changed stays.
	upd := ItemDraft{Type: "login", Title: "Bank 2", Fields: []DraftField{
		{ID: ptr(d.Fields[0].ID), Kind: "username", Value: ptr("bob")},
		{ID: ptr(d.Fields[1].ID), Kind: "password"}}}
	w.clock.advance(time.Minute)
	must(t, x.b.UpdateItem(id, upd))
	d2, err := x.b.GetItem(id)
	must(t, err)
	pw, err := x.b.RevealField(id, d2.Fields[1].ID)
	must(t, err)
	if d2.Title != "Bank 2" || *d2.Fields[0].Value != "bob" || pw != "s3cret-Passw0rd-long-enough" || d2.TOTP == nil ||
		d2.Versions != 2 {
		t.Fatalf("updated %+v", d2)
	}
	// The field ids of the old revision no longer reveal anything.
	_, err = x.b.RevealField(id, d.Fields[1].ID)
	wantCode(t, err, CodeNotFound)
	// A draft based on an outdated view is refused, as are invalid drafts.
	wantCode(t, x.b.UpdateItem(id, upd), CodeInvalid) // field ids of rev 0 against rev 1
	bad := []ItemDraft{
		{Type: "login", Title: "x", Tags: []string{"symbolon:vault"}},
		{Type: "login", Title: "x", TotpSecret: ptr("not base32!")},
		{Type: "login", Title: "x", Fields: []DraftField{{ID: ptr("1.9"), Kind: "password"}}},
		{Type: "login", Title: "x", Fields: []DraftField{{ID: ptr("1.0"), Kind: "password"}}}, // kind differs
		{Type: "login", Title: "x", Fields: []DraftField{{ID: ptr("10"), Kind: "password"}}},
		{Type: "login", Title: "x", Fields: []DraftField{{Kind: "card-cvv", Value: ptr("123")}}}, // schema
		{Type: "nonsense", Title: "x"},
	}
	for _, dr := range bad {
		if err := x.b.UpdateItem(id, dr); !errors.Is(err, CodeInvalid) {
			t.Fatalf("draft %+v: %v", dr, err)
		}
	}
	// A field without value and id is dropped; "" removes the TOTP secret.
	must(t, x.b.UpdateItem(id, ItemDraft{Type: "login", Title: "Bank 3", TotpSecret: ptr(""),
		Fields: []DraftField{{Kind: "text"}, {ID: ptr(d2.Fields[1].ID), Kind: "password"}}}))
	d3, err := x.b.GetItem(id)
	must(t, err)
	if d3.TOTP != nil || len(d3.Fields) != 1 {
		t.Fatalf("after removal %+v", d3)
	}
	// Creating refers to no existing field.
	_, err = x.b.CreateItem(pv, ItemDraft{Type: "login", Title: "y", Fields: []DraftField{{ID: ptr("0.0"), Kind: "password"}}})
	wantCode(t, err, CodeInvalid)
	_, err = x.b.CreateItem("zz", login("a", "b", "c"))
	wantCode(t, err, CodeNotFound)
	_, err = x.b.CreateItem(logs.NewID().String(), login("a", "b", "c"))
	wantCode(t, err, CodeNotFound)
	wantCode(t, x.b.UpdateItem("bad", upd), CodeNotFound)
	// A note keeps no password stamp.
	nid, err := x.b.CreateItem(pv, ItemDraft{Type: "note", Title: "N", Notes: "text"})
	must(t, err)
	nd, err := x.b.GetItem(nid)
	must(t, err)
	if *nd.Notes != "text" {
		t.Fatal("note")
	}
}

func TestWritesSyncFirstAndRetryNewItems(t *testing.T) {
	w, x := paired(t)
	list, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}})
	must(t, err)
	d, err := x.b.GetItem(list[0].ID)
	must(t, err)
	// The phone writes another item in between: the app syncs before it writes, so the update lands.
	w.phone.put(w.phone.personal(), logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "Phone"})
	must(t, x.b.UpdateItem(d.ID, ItemDraft{Type: "login", Title: "Mail 2", Fields: []DraftField{
		{ID: ptr(d.Fields[0].ID), Kind: "username"}, {ID: ptr(d.Fields[1].ID), Kind: "password"}}}))
	ov, err := x.b.GetOverview()
	must(t, err)
	if ov.AllCount != 2 {
		t.Fatalf("count %d", ov.AllCount)
	}
	// A head race lost after the sync (SY-3): a new item is written again under a fresh id.
	pv := ov.Vaults[0].ID
	x.w.net.onPutHead = func() {
		x.w.net.onPutHead = nil
		w.phone.put(w.phone.personal(), logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "Race"})
	}
	id, err := x.b.CreateItem(pv, ItemDraft{Type: "note", Title: "Neu"})
	must(t, err)
	if _, err := x.b.GetItem(id); err != nil {
		t.Fatal(err)
	}
	ov, err = x.b.GetOverview()
	must(t, err)
	if ov.AllCount != 4 {
		t.Fatalf("count after the race %d", ov.AllCount)
	}
	// The phone changes the item itself: the app's draft (based on the revision it showed) is refused.
	d2, err := x.b.GetItem(d.ID)
	must(t, err)
	k, _ := parseItemID(d.ID)
	w.phone.put(k.vault, k.item, &items.Plain{Type: items.TypeLogin, Title: "Phone edit"})
	wantCode(t, x.b.UpdateItem(d.ID, ItemDraft{Type: "login", Title: "late", Fields: []DraftField{
		{ID: ptr(d2.Fields[0].ID), Kind: "username"}}}), CodeNotFound)
}

func TestTrashRestorePurgeFavorite(t *testing.T) {
	_, x := paired(t)
	list, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}})
	must(t, err)
	id := list[0].ID
	must(t, x.b.SetFavorite(id, true))
	fav, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "favorites"}})
	must(t, err)
	if len(fav) != 1 || !fav[0].Favorite {
		t.Fatalf("favorites %+v", fav)
	}
	// Favourites are sealed under K_state and survive a lock.
	raw, err := os.ReadFile(filepath.Join(x.dir, "favorites"))
	must(t, err)
	if strings.Contains(string(raw), id[33:]) {
		t.Fatal("favourites in clear")
	}
	x.app.Lock()
	must(t, x.b.Unlock())
	ov, err := x.b.GetOverview()
	must(t, err)
	if ov.FavoriteCount != 1 {
		t.Fatalf("favourites after unlock %d", ov.FavoriteCount)
	}

	must(t, x.b.MoveToTrash(id))
	wantCode(t, x.b.MoveToTrash(id), CodeNotFound)
	_, err = x.b.GetItem(id)
	wantCode(t, err, CodeNotFound)
	all, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}})
	must(t, err)
	if len(all) != 0 {
		t.Fatal("trashed item listed")
	}
	trash, err := x.b.ListTrash()
	must(t, err)
	if len(trash) != 1 || trash[0].ID != id || !trash[0].Writable || trash[0].PurgeAt <= trash[0].TrashedAt {
		t.Fatalf("trash %+v", trash)
	}
	ov, err = x.b.GetOverview()
	must(t, err)
	if ov.TrashCount != 1 || ov.AllCount != 0 || ov.FavoriteCount != 0 {
		t.Fatalf("overview %+v", ov)
	}
	must(t, x.b.RestoreItem(id))
	wantCode(t, x.b.RestoreItem(id), CodeNotFound)
	wantCode(t, x.b.PurgeItem(id), CodeNotFound) // only trashed items are purged
	must(t, x.b.MoveToTrash(id))
	wantCode(t, x.b.SetFavorite(id, false), CodeNotFound)
	must(t, x.b.PurgeItem(id))
	trash, err = x.b.ListTrash()
	must(t, err)
	if len(trash) != 0 {
		t.Fatal("purged item in the trash")
	}
	wantCode(t, x.b.PurgeItem(id), CodeNotFound)
	wantCode(t, x.b.SetFavorite("bad", true), CodeNotFound)
}

func TestHistoryAndDiff(t *testing.T) {
	_, x := paired(t)
	list, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}})
	must(t, err)
	id := list[0].ID
	d, err := x.b.GetItem(id)
	must(t, err)
	must(t, x.b.UpdateItem(id, ItemDraft{Type: "login", Title: "Mail neu", URLs: []string{"https://b.example.org"},
		TotpSecret: ptr("JBSWY3DPEHPK3PXP"), Fields: []DraftField{
			{ID: ptr(d.Fields[0].ID), Kind: "username"}, {Kind: "password", Value: ptr("new password value 123")},
			{Kind: "text", Label: ptr("PIN-Notiz"), Value: ptr("x")}}}))
	must(t, x.b.MoveToTrash(id))
	must(t, x.b.RestoreItem(id))
	h, err := x.b.GetHistory(id)
	must(t, err)
	if len(h.Versions) != 4 || h.Withheld {
		t.Fatalf("history %+v", h)
	}
	want := []string{"restored", "trashed", "changed", "created"}
	for i, v := range h.Versions {
		if v.Change != want[i] || v.Current != (i == 0) || v.By != handle {
			t.Fatalf("version %d: %+v", i, v)
		}
	}
	if !slices.Contains(h.Versions[2].ChangedPaths, "field") || !slices.Contains(h.Versions[2].ChangedPaths, "title") {
		t.Fatalf("paths %v", h.Versions[2].ChangedPaths)
	}
	diff, err := x.b.GetDiff(id, 0, 1)
	must(t, err)
	var pwEntry, titleEntry, urlAdd, totp, labelled *DiffEntry
	for i := range diff {
		e := &diff[i]
		switch {
		case e.Path == "field" && e.FieldKind != nil && *e.FieldKind == "password":
			pwEntry = e
		case e.Path == "title":
			titleEntry = e
		case e.Path == "url" && e.Kind == "added":
			urlAdd = e
		case e.Path == "totp":
			totp = e
		case e.Path == "field" && e.Label != nil:
			labelled = e
		}
	}
	if pwEntry == nil || !pwEntry.Secret || pwEntry.Old != nil || pwEntry.New != nil {
		t.Fatalf("password entry %+v", pwEntry)
	}
	if titleEntry == nil || *titleEntry.Old != "Mail" || *titleEntry.New != "Mail neu" {
		t.Fatalf("title %+v", titleEntry)
	}
	if urlAdd == nil || urlAdd.Old != nil || *urlAdd.New != "https://b.example.org" {
		t.Fatalf("url %+v", urlAdd)
	}
	if totp == nil || totp.Old != nil || totp.New != nil {
		t.Fatalf("totp %+v", totp)
	}
	if labelled == nil || *labelled.FieldKind != "text" || *labelled.Label != "PIN-Notiz" {
		t.Fatalf("labelled %+v", labelled)
	}
	vals, err := x.b.RevealDiffValue(id, 0, 1, pwEntry.ID)
	must(t, err)
	if *vals.Old != "correct horse battery staple 42!" || *vals.New != "new password value 123" {
		t.Fatalf("revealed %+v", vals)
	}
	_, err = x.b.RevealDiffValue(id, 0, 1, totp.ID)
	wantCode(t, err, CodeInvalid)
	for _, bad := range []string{"x", "-1", "999"} {
		_, err = x.b.RevealDiffValue(id, 0, 1, bad)
		wantCode(t, err, CodeNotFound)
	}
	_, err = x.b.GetDiff(id, 0, 77)
	wantCode(t, err, CodeWithheld)
	_, err = x.b.RevealDiffValue(id, 77, 1, "0")
	wantCode(t, err, CodeWithheld)
	trashDiff, err := x.b.GetDiff(id, 1, 2)
	must(t, err)
	if len(trashDiff) != 1 || trashDiff[0].Path != "trashed" || trashDiff[0].Old != nil || trashDiff[0].New != nil {
		t.Fatalf("trash diff %+v", trashDiff)
	}
	removed, err := x.b.GetDiff(id, 1, 0)
	must(t, err)
	for _, e := range removed {
		if e.Path == "url" && e.Kind == "removed" && (e.Old == nil || e.New != nil) {
			t.Fatalf("removed url %+v", e)
		}
	}
	_, err = x.b.GetHistory("bad")
	wantCode(t, err, CodeNotFound)
}

// TestWriteWithoutIdentity: the app syncs while another device uploads a rotation: it takes the new account key, but the
// wrap of the new identity is not there yet. It cannot sign then: a write reports it, and the first
// write after the wrap arrived loads it.
func TestWriteWithoutIdentity(t *testing.T) {
	w, x, _ := secretsWorld(t)
	ph := w.phone
	pv := ph.personal().String()
	_, err := ph.eng.SyncVault(w.ctx, ph.personal())
	must(t, err)
	out, err := ph.d.Rotate(logs.ReasonScheduled, ph.eng.VaultLog(ph.personal()))
	must(t, err)
	must(t, ph.eng.Publish(w.ctx, &account.Output{Account: out.Account, Envelopes: out.Envelopes}))
	if st, err := x.b.SyncNow(); err == nil && st.Problem == nil {
		t.Fatalf("the sync does not report the missing identity: %+v", st)
	}
	if _, err := x.b.CreateItem(pv, login("Bank", "alice", "s3cret-Passw0rd-long-enough")); err == nil {
		t.Fatal("written without an identity")
	}
	must(t, ph.eng.Publish(w.ctx, &account.Output{Blobs: out.Blobs, Vault: out.Vault}))
	_, err = ph.eng.LoadKeyring(w.ctx, ph.d)
	must(t, err)
	ph.put(ph.personal(), logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "anchor"}) // by the new identity
	_, err = x.b.CreateItem(pv, login("Bank", "alice", "s3cret-Passw0rd-long-enough"))
	must(t, err)
	st, err := x.b.SyncNow()
	must(t, err)
	if st.Problem != nil {
		t.Fatalf("sync after the wraps arrived: %+v", st)
	}
}

// TestWriteWithReplacedIdentity: the app knows of another device's rotation, but its sync found no new account key yet.
// It writes nothing into a shared or secrets vault then, and writes again after the rest of the rotation arrived.
func TestWriteWithReplacedIdentity(t *testing.T) {
	w, x, v := secretsWorld(t)
	ph := w.phone
	_, err := ph.eng.SyncVault(w.ctx, ph.personal())
	must(t, err)
	out, err := ph.d.Rotate(logs.ReasonScheduled, ph.eng.VaultLog(ph.personal()))
	must(t, err)
	must(t, ph.eng.Publish(w.ctx, &account.Output{Account: out.Account}))
	if st, err := x.b.SyncNow(); err == nil && st.Problem == nil {
		t.Fatalf("the sync does not report the missing key: %+v", st)
	}
	n := len(w.srv.Heads(v))
	if _, err := x.b.CreateItem(v.String(), login("Bank", "alice", "s3cret-Passw0rd-long-enough")); err == nil {
		t.Fatal("written with the replaced identity")
	}
	if len(w.srv.Heads(v)) != n {
		t.Fatal("a head that no device accepts was uploaded")
	}
}
