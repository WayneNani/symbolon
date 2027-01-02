package vaultapp

import (
	"fmt"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/health"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// favorites returns the titles of the favourites, sorted.
func (x *desk) favorites() []string {
	x.w.t.Helper()
	list, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "favorites"}})
	must(x.w.t, err)
	titles := make([]string, 0, len(list))
	for _, it := range list {
		titles = append(titles, it.Title)
	}
	return titles
}

// wantFavorites syncs and compares the favourites.
func (x *desk) wantFavorites(want ...string) {
	x.w.t.Helper()
	_, err := x.b.SyncNow()
	must(x.w.t, err)
	if got := x.favorites(); !slices.Equal(got, want) {
		x.w.t.Fatalf("favourites %v, want %v", got, want)
	}
}

func (x *desk) star(on bool, titles ...string) error {
	x.w.t.Helper()
	ids := make([]string, 0, len(titles))
	for _, title := range titles {
		ids = append(ids, x.idOf(title))
	}
	return x.b.SetFavorites(ids, on)
}

// heads returns how many heads the server holds of a vault.
func (w *world) heads(v logs.ID) int { return len(w.srv.Heads(v)) }

// starred returns an app with the items Mail, A, B and C.
func starred(t *testing.T) (*world, *desk) {
	t.Helper()
	w, x := paired(t)
	for _, title := range []string{"A", "B", "C"} {
		w.phone.put(w.phone.personal(), logs.NewID(), &items.Plain{Type: items.TypeNote, Title: title})
	}
	_, err := x.b.SyncNow()
	must(t, err)
	return w, x
}

// TestFavoritesReadOnly (04 IT-17; 07 UC-2): an unconfirmed device shows the favourites and changes none.
func TestFavoritesReadOnly(t *testing.T) {
	w, x := starred(t)
	must(t, x.star(true, "A"))
	heads := w.heads(w.phone.personal())
	unconfirm(t, x)
	x.wantFavorites("A")
	wantCode(t, x.star(true, "B"), CodeInvalid)
	if x.wantFavorites("A"); w.heads(w.phone.personal()) != heads {
		t.Fatal("written")
	}
}

// TestFavoritesTwoDevices (04 IT-17, SY-3a): what two devices mark at the same moment adds up in one record, also the very
// first ones.
func TestFavoritesTwoDevices(t *testing.T) {
	w, x := starred(t)
	y := w.desk()
	y.pair()
	// meets lets y act right before the next head of x is stored.
	meets := func(other, own func() error) {
		t.Helper()
		w.net.onPutHead = func() { w.net.onPutHead = nil; must(t, other()) }
		must(t, own())
	}
	both := func(want ...string) {
		t.Helper()
		x.wantFavorites(want...)
		y.wantFavorites(want...)
	}
	meets(func() error { return y.star(true, "B") }, func() error { return x.star(true, "A") })
	both("A", "B")
	records := 0
	for _, e := range x.app.s.read(x.app.s.personal()) {
		if slices.Contains(e.plain.Tags, devicelayer.TagFavorites) {
			records++
		}
	}
	if records != 1 {
		t.Fatalf("%d records", records)
	}
	meets(func() error { return y.star(false, "A") }, func() error { return x.star(true, "C", "Mail") })
	both("B", "C", "Mail")
	// The same on both: the second device finds it done and writes nothing.
	n := w.heads(w.phone.personal())
	meets(func() error { return y.star(true, "A") }, func() error { return x.star(true, "A") })
	if got := w.heads(w.phone.personal()); got != n+1 {
		t.Fatalf("%d heads", got-n)
	}
	if got := x.favorites(); !slices.Equal(got, []string{"A", "B", "C", "Mail"}) {
		t.Fatalf("without a sync %v", got)
	}
	// Opposite: the later one counts.
	meets(func() error { return y.star(false, "A") }, func() error { return x.star(false, "B") })
	must(t, x.star(true, "A"))
	both("A", "C", "Mail")
}

// TestFavoritesCost: a star is one request and one head, none if it changes nothing, and it leaves the health report, the
// breach check and the rest of the index as they are. What another device wrote meanwhile does reach the index.
func TestFavoritesCost(t *testing.T) {
	w, x := starred(t)
	pv := w.phone.personal()
	s := x.app.s
	report, breach := s.healthReport(), &health.Report{}
	s.breach = breach
	gen, heads, asked := s.gen, w.heads(pv), w.net.ahead.all
	must(t, x.star(true, "A", "B"))
	if w.heads(pv) != heads+1 || w.net.ahead.all != asked+1 {
		t.Fatalf("%d heads, %d requests", w.heads(pv)-heads, w.net.ahead.all-asked)
	}
	calls := w.net.calls
	must(t, x.star(true, "A"))
	must(t, x.star(false, "C"))
	must(t, x.b.SetFavorites(nil, true))
	if w.net.calls != calls {
		t.Fatal("asked the server for no change")
	}
	if s.report != report || s.breach != breach || s.gen != gen {
		t.Fatal("a star dropped the findings")
	}
	w.net.onPutHead = func() {
		w.net.onPutHead = nil
		w.phone.put(pv, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "D"})
	}
	must(t, x.star(false, "A"))
	if got := titlesOf(t, x); !slices.Equal(got, []string{"A", "B", "C", "D", "Mail"}) || s.gen == gen {
		t.Fatalf("items %v", got)
	}
	if got := x.favorites(); !slices.Equal(got, []string{"B"}) {
		t.Fatalf("favourites %v", got)
	}
}

// TestFavoritesOffline (07 CS-18, CS-24): the favourites are there before the first sync and without a server; changing them
// needs one.
func TestFavoritesOffline(t *testing.T) {
	w, x := earlyDesk(t)
	id := func() string { return x.idOf("Mail") }
	x.answer <- nil
	must(t, x.b.Unlock())
	x.ends(t, "")
	must(t, x.b.SetFavorites([]string{id()}, true))
	x.app.Lock()
	for len(x.asked) > 0 {
		<-x.asked
	}
	must(t, x.b.Unlock())
	within(t, x.asked)
	if got := x.favorites(); !slices.Equal(got, []string{"Mail"}) {
		t.Fatalf("early %v", got)
	}
	x.answer <- client.ErrUnavailable
	x.ends(t, "")
	if got := x.favorites(); !slices.Equal(got, []string{"Mail"}) {
		t.Fatalf("offline %v", got)
	}
	heads := w.heads(w.phone.personal())
	wantCode(t, x.b.SetFavorites([]string{id()}, false), CodeUnavailable)
	if got := x.favorites(); !slices.Equal(got, []string{"Mail"}) || w.heads(w.phone.personal()) != heads {
		t.Fatalf("changed offline: %v", got)
	}
}

// TestFavoritesShared (04 IT-17): items of a vault that one only reads can be favourites. They stay in the own personal
// vault, and a record in a shared vault means nothing.
func TestFavoritesShared(t *testing.T) {
	f := newFamily(t)
	x := f.desk()
	x.pair()
	var ids []string
	for _, v := range []logs.ID{f.teamVlt, f.shared} {
		list, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "vault", VaultID: v.String()}})
		must(t, err)
		ids = append(ids, list[0].ID)
	}
	heads := f.heads(f.teamVlt) + f.heads(f.shared)
	must(t, x.b.SetFavorites(ids[:1], true))
	f.bob.put(f.shared, logs.NewID(), favoritesPlain(map[key]bool{mustKey(t, ids[1]): true}))
	x.wantFavorites("WLAN ")
	if got := f.heads(f.teamVlt) + f.heads(f.shared); got != heads+1 {
		t.Fatal("something was written into a shared vault")
	}
}

// TestFavoritesForgotten (04 IT-17): the next change drops what was deleted for good. An id in a vault that the device does not
// read stays until a limit is reached; then those go whose vault the account does not have any more.
func TestFavoritesForgotten(t *testing.T) {
	w, x := starred(t)
	s := x.app.s
	must(t, x.star(true, "A", "B"))
	purged := mustKey(t, x.idOf("A"))
	must(t, x.trash(x.idOf("A")))
	x.wantFavorites("B")
	if !s.favorites[purged] {
		t.Fatal("the trash drops a favourite")
	}
	must(t, x.b.PurgeItem(itemID(purged)))
	gone, unsynced, waiting := key{logs.NewID(), logs.NewID()}, key{logs.NewID(), logs.NewID()}, key{logs.NewID(), logs.NewID()}
	// fill writes a record with these and n more ids of a vault that waits, over several vaults or in one.
	fill := func(n int, vaults bool) {
		t.Helper()
		favs := map[key]bool{gone: true, unsynced: true, waiting: true}
		if !vaults {
			favs[purged] = true
		}
		for i := range n {
			k := key{waiting.vault, logs.NewID()}
			if vaults {
				k.vault = logs.ID{1, byte(i >> 8), byte(i)}
			}
			favs[k] = true
		}
		w.phone.put(w.phone.personal(), logs.ID(s.favoritesRecord().item), favoritesPlain(favs))
		_, err := x.b.SyncNow()
		must(t, err)
		s.unsynced, s.pending = []logs.ID{unsynced.vault}, []logs.ID{waiting.vault}
	}
	fill(0, false)
	must(t, x.star(true, "B"))
	if s.purged(key{s.personal(), logs.NewID()}) {
		t.Fatal("an item that the vault never showed counts as deleted")
	}
	if s.favorites[purged] || !s.favorites[gone] || !s.favorites[unsynced] || !s.favorites[waiting] || len(s.favorites) != 4 {
		t.Fatalf("favourites %v", s.favorites)
	}
	fill(maxFavorites-4, false) // with B 1000 without the deleted one
	must(t, x.star(true, "B"))
	if !s.favorites[gone] || len(s.favorites) != maxFavorites {
		t.Fatalf("%d favourites", len(s.favorites))
	}
	must(t, x.star(true, "C"))
	if s.favorites[gone] || !s.favorites[unsynced] || len(s.favorites) != maxFavorites {
		t.Fatalf("%d favourites", len(s.favorites))
	}
	heads := w.heads(w.phone.personal())
	wantCode(t, x.star(true, "Mail"), CodeInvalid)
	if w.heads(w.phone.personal()) != heads {
		t.Fatal("written beyond the limit")
	}
	must(t, x.star(false, "C"))
	must(t, x.star(true, "Mail"))
	// A field per vault (IT-12).
	for n, want := range map[int]int{items.MaxFields - 4: items.MaxFields, items.MaxFields - 3: 3} {
		fill(n, true)
		must(t, x.star(true, "B"))
		if len(s.favorites) != want {
			t.Fatalf("%d favourites, want %d", len(s.favorites), want)
		}
	}
}

// TestFavoritesRecord: what is no id in a record is none, and of two records the one with the lowest item id counts.
func TestFavoritesRecord(t *testing.T) {
	w, x := starred(t)
	a, b := mustKey(t, x.idOf("A")), mustKey(t, x.idOf("B"))
	p := favoritesPlain(map[key]bool{a: true})
	p.Fields[0].Value = "zz " + p.Fields[0].Value + " abcd"
	p.Fields = append(p.Fields, items.Field{Kind: items.KindText, Label: "vault", Value: a.item.String()})
	w.phone.put(w.phone.personal(), logs.ID{2}, favoritesPlain(map[key]bool{b: true}))
	x.wantFavorites("B")
	w.phone.put(w.phone.personal(), logs.ID{1}, p)
	x.wantFavorites("A")
	if len(x.app.s.favorites) != 1 {
		t.Fatalf("favourites %v", x.app.s.favorites)
	}
	two := favoritesPlain(map[key]bool{{logs.ID{2}, logs.ID{9}}: true, {logs.ID{1}, logs.ID{8}}: true, {logs.ID{1}, logs.ID{7}}: true})
	want := fmt.Sprintf("%s=%s %s;%s=%s;", logs.ID{1}, logs.ID{7}, logs.ID{8}, logs.ID{2}, logs.ID{9})
	got := ""
	for _, f := range two.Fields {
		got += f.Label + "=" + f.Value + ";"
	}
	if got != want || !slices.Equal(two.Tags, []string{"symbolon:favorites"}) || !two.Valid() {
		t.Fatalf("record %+v", two)
	}
}

// TestFavoritesRefused: a change that fails or was not read back says so.
func TestFavoritesRefused(t *testing.T) {
	w, x := starred(t)
	w.net.down = client.ErrUnavailable
	wantCode(t, x.star(true, "A"), CodeUnavailable)
	w.net.down = nil
	after := w.net.unread(w.phone.personal())
	wantCode(t, x.star(true, "A"), CodeSavedUnread)
	after()
	x.wantFavorites("A")
}
