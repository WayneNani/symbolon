package vaultapp

import (
	"testing"

	"github.com/WayneNani/symbolon/core/autofill"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

func fillLogin(title string, urls []string, fields ...items.Field) *items.Plain {
	return &items.Plain{Type: items.TypeLogin, Title: title, URLs: urls, Fields: fields}
}

func user(v string) items.Field { return items.Field{Kind: items.KindUsername, Value: v} }
func pass(v string) items.Field { return items.Field{Kind: items.KindPassword, Value: v} }

// autofillWorld pairs an app with logins for web pages and apps, a trashed login, an API key with a matching URL and
// a login without a password.
func autofillWorld(t *testing.T) (*desk, *Autofill) {
	w := newWorld(t)
	pv := w.phone.personal()
	w.phone.put(pv, logs.NewID(), fillLogin("Mail", []string{"https://mail.example.org/login"},
		user("alice@example.org"), pass("mail-secret")))
	w.phone.put(pv, logs.NewID(), fillLogin("alpha mail", []string{"http://other.example", "mail.example.org"},
		user("second"), pass("second-secret")))
	w.phone.put(pv, logs.NewID(), fillLogin("Bank app", []string{"androidapp://org.example.bank"},
		user("bob"), pass("bank-secret")))
	w.phone.put(pv, logs.NewID(), fillLogin("Only user", []string{"https://user.example"}, user("carol")))
	trashed := fillLogin("Old mail", []string{"https://mail.example.org"}, user("old"), pass("old-secret"))
	trashed.Trashed = w.now()
	w.phone.put(pv, logs.NewID(), trashed)
	w.phone.put(pv, logs.NewID(), &items.Plain{Type: items.TypeAPIKey, Title: "Mail API",
		URLs: []string{"https://mail.example.org"}, Fields: []items.Field{{Kind: items.KindAPIKey, Value: "k"}}})
	x := w.desk()
	x.pair()
	return x, NewAutofill(x.app)
}

func target(t *testing.T, web, app string) autofill.Target {
	t.Helper()
	if web != "" {
		tg, err := autofill.Web(web)
		must(t, err)
		return tg
	}
	tg, err := autofill.App(app)
	must(t, err)
	return tg
}

func TestAutofillCandidates(t *testing.T) {
	_, f := autofillWorld(t)
	cases := []struct {
		web, app string
		want     []string // titles
	}{
		{"https://mail.example.org", "", []string{"alpha mail", "Mail"}},
		{"http://mail.example.org", "", []string{}},
		{"http://other.example", "", []string{"alpha mail"}},
		{"https://login.mail.example.org", "", []string{}},
		{"", "org.example.bank", []string{"Bank app"}},
		{"", "org.example.evil", []string{}},
		{"https://user.example", "", []string{"Only user"}},
	}
	for _, c := range cases {
		got, err := f.Candidates(target(t, c.web, c.app))
		must(t, err)
		if len(got) != len(c.want) {
			t.Fatalf("%s%s: %d candidates, want %v", c.web, c.app, len(got), c.want)
		}
		for i, g := range got {
			if g.Title != c.want[i] {
				t.Fatalf("%s%s: candidate %d is %q, want %q", c.web, c.app, i, g.Title, c.want[i])
			}
			if g.ItemID == "" {
				t.Fatal("candidate without id")
			}
		}
	}
}

func TestAutofillCandidatesSameTitle(t *testing.T) {
	w := newWorld(t)
	pv := w.phone.personal()
	a, b := logs.ID{1}, logs.ID{2}
	w.phone.put(pv, b, fillLogin("Mail", []string{"https://mail.example.org"}, user("b")))
	w.phone.put(pv, a, fillLogin("mail", []string{"https://mail.example.org"}, user("a")))
	x := w.desk()
	x.pair()
	got, err := NewAutofill(x.app).Candidates(target(t, "https://mail.example.org", ""))
	must(t, err)
	if len(got) != 2 {
		t.Fatalf("%d candidates", len(got))
	}
	if got[0].Username != "a" {
		t.Fatalf("ties are not ordered by id: %+v", got)
	}
}

func TestAutofillLogin(t *testing.T) {
	x, f := autofillWorld(t)
	mail := target(t, "https://mail.example.org", "")
	cands, err := f.Candidates(mail)
	must(t, err)
	l, err := f.Login(cands[1].ItemID, mail)
	must(t, err)
	if l.Username != "alice@example.org" {
		t.Fatalf("user %q", l.Username)
	}
	if l.Password != "mail-secret" {
		t.Fatal("wrong password")
	}
	// The same item for another target: not found (AF-6).
	_, err = f.Login(cands[1].ItemID, target(t, "https://evil.example", ""))
	wantCode(t, err, CodeNotFound)
	_, err = f.Login(cands[1].ItemID, target(t, "", "org.example.mail"))
	wantCode(t, err, CodeNotFound)
	// An API key with a matching URL and an unknown id are not logins.
	list, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}, Text: "Mail API"})
	must(t, err)
	_, err = f.Login(list[0].ID, mail)
	wantCode(t, err, CodeNotFound)
	_, err = f.Login("nonsense", mail)
	wantCode(t, err, CodeNotFound)
	// A login without a password gives its user name only.
	only := target(t, "https://user.example", "")
	cands, err = f.Candidates(only)
	must(t, err)
	l, err = f.Login(cands[0].ItemID, only)
	must(t, err)
	if l.Username != "carol" {
		t.Fatalf("user %q", l.Username)
	}
	if l.Password != "" {
		t.Fatal("a password out of nowhere")
	}
	// Locked: both calls answer locked (AF-7).
	x.app.Lock()
	_, err = f.Candidates(mail)
	wantCode(t, err, CodeLocked)
	_, err = f.Login(cands[0].ItemID, only)
	wantCode(t, err, CodeLocked)
}

func TestStorageHardware(t *testing.T) {
	w := newWorld(t)
	x := w.desk()
	cfg := x.app.cfg
	cfg.Storage = logs.StorageHardware
	x.app = New(cfg)
	x.b = NewBindings(x.app)
	x.pair()
	_, err := w.phone.eng.SyncAccount(w.ctx)
	must(t, err)
	found := false
	for _, a := range w.phone.d.Log().Authorities() {
		if a.ID == x.app.s.d.Authority() {
			found = a.Storage == logs.StorageHardware
		}
	}
	if !found {
		t.Fatal("the paired device did not register hardware storage")
	}
}
