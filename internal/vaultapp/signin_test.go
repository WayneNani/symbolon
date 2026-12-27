package vaultapp

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/internal/ctap"
	"github.com/WayneNani/symbolon/internal/ctap/ctaptest"
)

// loginAt is a login of a website with a user name and ways to sign in.
func loginAt(title, url, user string, ways ...items.SignIn) *items.Plain {
	p := &items.Plain{Type: items.TypeLogin, Title: title, URLs: []string{url}, SignIn: ways}
	if user != "" {
		p.Fields = []items.Field{{Kind: items.KindUsername, Value: user}}
	}
	return p
}

func way(kind, where string) items.SignIn { return items.SignIn{Kind: kind, Where: where} }

// idOf returns the item id of the live item with the title.
func (x *desk) idOf(title string) string {
	x.w.t.Helper()
	l, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}, Text: title})
	must(x.w.t, err)
	for _, i := range l {
		if i.Title == title {
			return i.ID
		}
	}
	x.w.t.Fatalf("no item %q", title)
	return ""
}

// TestSignInWays (04 IT-16): the ways of a draft are stored and shown, the history names them.
func TestSignInWays(t *testing.T) {
	_, x := paired(t)
	o, err := x.b.GetOverview()
	must(t, err)
	d := ItemDraft{Type: "login", Title: "Shop", SignIn: []SignInWay{{"security-key", " YubiKey A "}, {"totp", ""},
		{"security-key", "yubikey a"}, {"security-key", "YubiKey B"}}}
	id, err := x.b.CreateItem(o.Vaults[0].ID, d)
	must(t, err)
	it, err := x.b.GetItem(id)
	must(t, err)
	want := []SignInWay{{"security-key", "YubiKey A"}, {"totp", ""}, {"security-key", "YubiKey B"}}
	if !slices.Equal(it.SignIn, want) {
		t.Fatalf("%+v", it.SignIn)
	}
	d.SignIn = []SignInWay{{"phone", "Handy"}, {"totp", ""}}
	must(t, x.b.UpdateItem(id, d))
	diff, err := x.b.GetDiff(id, 0, 1)
	must(t, err)
	var got []string
	for _, e := range diff {
		if e.Path != "signin" || e.FieldKind == nil || e.Secret {
			t.Fatalf("%+v", e)
		}
		v := e.New
		if e.Kind == "removed" {
			v = e.Old
		}
		got = append(got, e.Kind+" "+*e.FieldKind+" "+*v)
	}
	if !slices.Equal(got, []string{"removed security-key YubiKey A", "removed security-key YubiKey B", "added phone Handy"}) {
		t.Fatalf("%q", got)
	}
	r, err := x.b.GetSecurityReport()
	must(t, err)
	var cats []string
	for _, f := range r.Findings {
		if f.ItemID == id {
			cats = append(cats, f.Category)
		}
	}
	if !slices.Equal(cats, []string{"weak-way"}) || r.WeakWay != 1 || r.OneWay != 0 {
		t.Fatalf("%q %+v", cats, r)
	}
	for name, bad := range map[string]ItemDraft{
		"unknown kind": {Type: "login", Title: "x", SignIn: []SignInWay{{"sms", ""}}},
		"a note":       {Type: "note", Title: "x", SignIn: []SignInWay{{"totp", ""}}},
		"long place":   {Type: "login", Title: "x", SignIn: []SignInWay{{"totp", strings.Repeat("x", items.MaxSignInWhere+1)}}},
	} {
		if _, err := x.b.CreateItem(o.Vaults[0].ID, bad); codeOf(err) != CodeInvalid {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestTags: the tags in use with their live items, and the list of one tag.
func TestTags(t *testing.T) {
	w, x := paired(t)
	pv := w.phone.personal()
	put := func(title string, trashed uint64, tags ...string) {
		w.phone.put(pv, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: title, Tags: tags, Trashed: trashed})
	}
	put("one", 0, "b", "Arbeit", "b")
	put("two", 0, "Arbeit")
	put("three", 0, "a")
	put("gone", 5, "Arbeit", "old")
	x.synced(t)
	o, err := x.b.GetOverview()
	must(t, err)
	if want := []TagCount{{"Arbeit", 2}, {"a", 1}, {"b", 1}}; !slices.Equal(o.Tags, want) {
		t.Fatalf("%+v", o.Tags)
	}
	for tag, want := range map[string][]string{"Arbeit": {"one", "two"}, "arbeit": nil, "old": nil, "b": {"one"}} {
		l, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "tag", Tag: tag}})
		must(t, err)
		var got []string
		for _, i := range l {
			got = append(got, i.Title)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: %q", tag, got)
		}
	}
}

// TestSignInPlaces: every place with its logins, and which of them have no other way.
func TestSignInPlaces(t *testing.T) {
	w, x := paired(t)
	pv := w.phone.personal()
	const url = "https://example.org"
	gone := loginAt("gone", url, "", way("push", "C"))
	gone.Trashed = 5
	otp := loginAt("otp", url, "", way("security-key", "A"))
	otp.TOTP = &items.TOTP{Secret: []byte{1}}
	for _, p := range []*items.Plain{gone, otp, loginAt("both", url, "", way("security-key", "A"), way("passkey", "b"), way("passkey", "a")),
		loginAt("one", url, "", way("passkey", "a"), way("security-key", "A")), loginAt("nowhere", url, "", way("push", "")),
		loginAt("a phone", url, "", way("codes", "b"), way("push", "z"))} {
		w.phone.put(pv, logs.NewID(), p)
	}
	x.synced(t)
	got, err := x.b.GetSignInPlaces()
	must(t, err)
	id := x.idOf
	want := []SignInPlace{
		{"A", []PlacedLogin{{id("both"), "both", []string{"security-key", "passkey"}, false},
			{id("one"), "one", []string{"passkey", "security-key"}, true}, {id("otp"), "otp", []string{"security-key"}, false}}},
		{"b", []PlacedLogin{{id("a phone"), "a phone", []string{"codes"}, false}, {id("both"), "both", []string{"passkey"}, false}}},
		{"z", []PlacedLogin{{id("a phone"), "a phone", []string{"push"}, false}}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v", got)
	}
	o, err := x.b.GetOverview()
	must(t, err)
	if !slices.Equal(o.Places, []string{"A", "b", "z"}) {
		t.Fatalf("places %q", o.Places)
	}
	found, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}, Text: "Z"})
	must(t, err)
	if len(found) != 1 || found[0].Title != "a phone" {
		t.Fatalf("search by place: %+v", found)
	}
	r, err := x.b.GetSecurityReport()
	must(t, err)
	var oneWay []string
	for _, f := range r.Findings {
		if f.Category == "one-way" {
			oneWay = append(oneWay, f.ItemID)
		}
	}
	slices.Sort(oneWay)
	if ids := slices.Sorted(slices.Values([]string{id("nowhere"), id("one")})); !slices.Equal(oneWay, ids) || r.OneWay != 2 {
		t.Fatalf("one way: %q, %d", oneWay, r.OneWay)
	}
}

// TestReadKeyPasskeys (05 SK-6a): which login a passkey of a key belongs to, and which logins name a passkey that is not there.
func TestReadKeyPasskeys(t *testing.T) {
	w, x := paired(t)
	pv := w.phone.personal()
	const key = "YubiKey A"
	on := way("passkey", key)
	note := &items.Plain{Type: items.TypeNote, Title: "note on site.example"}
	bob := loginAt("org bob", "site.example", "", on)
	bob.Fields = []items.Field{{Kind: items.KindEmail, Value: "Bob@mail.example"}, {Kind: items.KindText, Label: "friend", Value: "zoe"}}
	noUser := loginAt("no user", "https://nouser.example", "")
	noUser.Fields = []items.Field{{Kind: items.KindUsername}}
	for _, p := range []*items.Plain{
		note,
		loginAt("org alice", "https://login.site.example:8443/x", "alice"),
		bob,
		noUser,
		loginAt("other user", "https://other.example", "carol"),
		loginAt("twin 1", "https://twin.example", "dave"), loginAt("twin 2", "https://twin.example", "dave"),
		loginAt("chosen 1", "https://chosen.example", "dave", on), loginAt("chosen 2", "https://chosen.example", "dave"),
		loginAt("other site", "https://portal.example", "erin", on),
		loginAt("lost", "https://lost.example", "frank", way("passkey", "yubikey a"), way("security-key", key)),
		loginAt("elsewhere", "https://lost.example", "grace", way("passkey", "YubiKey B")),
		loginAt("suffix", "https://notsite.example", "alice"),
	} {
		w.phone.put(pv, logs.NewID(), p)
	}
	x.synced(t)
	k := ctaptest.New(ctaptest.Config{PIN: "1234", CredMgmt: 0x0a, Residents: []ctaptest.Resident{
		{RPID: "site.example", User: "ALICE"}, {RPID: "site.example", User: "bob@mail.example"},
		{RPID: "site.example", User: "zoe"}, {RPID: "nouser.example", User: "x"}, {RPID: "other.example"},
		{RPID: "other.example", User: "mallory\u202e"}, {RPID: "twin.example", User: "dave"},
		{RPID: "login.sso.example", ShownRPID: "login…example", User: "erin"}, {RPID: "chosen.example", User: "dave"},
		{RPID: "site.example"}}})
	x.app.cfg.SecurityKeys = k.Opener()
	got, err := x.b.ReadKeyPasskeys("1234", " "+key)
	must(t, err)
	type row struct {
		rp, user string
		items    []string
		choice   string
		known    bool
	}
	titles := func(l []ItemSummary) []string {
		out := []string{}
		for _, i := range l {
			out = append(out, i.Title)
		}
		return out
	}
	var rows []row
	for _, p := range got.Passkeys {
		choice := ""
		if p.ItemID != "" {
			it, err := x.b.GetItem(p.ItemID)
			must(t, err)
			choice = it.Title
		}
		rows = append(rows, row{p.RPID, p.User, titles(p.Items), choice, p.Known})
	}
	org, other := []string{"org alice", "org bob"}, []string{"other user"}
	want := []row{
		{"site.example", "ALICE", org, "org alice", false},
		{"site.example", "bob@mail.example", org, "org bob", true},
		{"site.example", "zoe", org, "", false},
		{"site.example", "", org, "", false},
		{"nouser.example", "x", []string{"no user"}, "no user", false},
		{"other.example", "", other, "other user", false},
		{"other.example", `mallory\u202e`, other, "", false},
		{"twin.example", "dave", []string{"twin 1", "twin 2"}, "", false},
		{"login…example", "erin", []string{}, "", false}, // one name everywhere: not the login of another website
		{"chosen.example", "dave", []string{"chosen 1", "chosen 2"}, "chosen 1", true},
	}
	if !reflect.DeepEqual(rows, want) {
		t.Fatalf("got  %+v\nwant %+v", rows, want)
	}
	if !slices.Equal(titles(got.Missing), []string{"lost", "other site"}) {
		t.Fatalf("missing %q", titles(got.Missing))
	}

	// What the user ticked is written, one login at a time; the rest of the item stays.
	id := x.idOf("org alice")
	must(t, x.b.SetKeyPasskey(id, key, true)) // the second version: reading wrote none
	it, err := x.b.GetItem(id)
	must(t, err)
	if !slices.Equal(it.SignIn, []SignInWay{{"passkey", key}}) || it.Versions != 2 || *it.Fields[0].Value != "alice" {
		t.Fatalf("%+v", it)
	}
	must(t, x.b.SetKeyPasskey(id, key, true)) // there already: no new version
	lost := x.idOf("lost")
	must(t, x.b.SetKeyPasskey(lost, key, false))
	it, err = x.b.GetItem(lost)
	must(t, err)
	if !slices.Equal(it.SignIn, []SignInWay{{"security-key", key}}) || it.Versions != 2 {
		t.Fatalf("%+v", it)
	}
	if it, err = x.b.GetItem(id); err != nil || it.Versions != 2 {
		t.Fatalf("%+v, %v", it, err)
	}
	wantCode(t, x.b.SetKeyPasskey("nope", key, true), CodeNotFound)
	wantCode(t, x.b.SetKeyPasskey(x.idOf(note.Title), key, true), CodeInvalid)

	// Logins of a vault that this device may not write are not offered.
	v, ok := x.app.s.vault(pv)
	if !ok {
		t.Fatal("no personal vault")
	}
	v.writable = false
	got, err = x.b.ReadKeyPasskeys("1234", key)
	must(t, err)
	if len(got.Passkeys) != 10 || len(got.Passkeys[0].Items) != 0 || len(got.Missing) != 0 {
		t.Fatalf("%+v", got)
	}
}

// TestReadKeyPasskeysRefused: what stops the reading, and that the lock ends it.
func TestReadKeyPasskeysRefused(t *testing.T) {
	_, x := paired(t)
	read := func(pin string, want Code) {
		t.Helper()
		_, err := x.b.ReadKeyPasskeys(pin, "A")
		wantCode(t, err, want)
	}
	read("1234", CodeUnavailable)
	cfg := ctaptest.Config{PIN: "1234", CredMgmt: 0x0a}
	key := ctaptest.New(cfg)
	x.app.cfg.SecurityKeys = key.Opener()
	read("", CodePINRequired)
	read("4321", CodePINInvalid)
	x.app.cfg.SecurityKeys = func() ([]ctap.Conn, error) { return []ctap.Conn{key.Conn(), ctaptest.New(cfg).Conn()}, nil }
	read("1234", CodeSecurityKey)
	x.app.cfg.SecurityKeys = func() ([]ctap.Conn, error) { return nil, nil }
	read("1234", CodeSecurityKey)
	x.app.cfg.SecurityKeys = ctaptest.New(ctaptest.Config{PIN: "1234"}).Opener()
	read("1234", CodeKeyUnsuitable)
	_, end, err := x.app.beginKeyCeremony(t.Context())
	must(t, err)
	read("1234", CodeKeyBusy)
	end()
	locking := cfg
	locking.Tamper = func(cmd byte, resp []byte) []byte {
		if cmd == 0x0a {
			x.app.Lock()
		}
		return resp
	}
	x.app.cfg.SecurityKeys = ctaptest.New(locking).Opener()
	read("1234", CodeLocked)
	read("1234", CodeLocked)
}
