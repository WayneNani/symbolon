package vaultapp

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

func TestPairUnlockLockFlow(t *testing.T) {
	w := newWorld(t)
	x := w.desk()
	setup, err := x.b.GetSetup()
	must(t, err)
	if setup.Kind != "new" || *setup.KeyStore != "secret-service" || setup.Code != nil {
		t.Fatalf("setup %+v", setup)
	}
	st, err := x.b.GetLockState()
	must(t, err)
	if st != Locked {
		t.Fatal(st)
	}
	_, err = x.b.GetOverview()
	wantCode(t, err, CodeLocked)
	wantCode(t, x.b.Unlock(), CodeNotFound) // no device yet

	code, err := x.b.StartPairing(PairingRequest{Server: origin + "/", Handle: " alice ", DeviceName: "laptop"})
	must(t, err)
	if len(code.Code) < 20 {
		t.Fatalf("code %q", code.Code)
	}
	setup, err = x.b.GetSetup()
	must(t, err)
	if setup.Kind != "pairing" || *setup.Code != code.Code {
		t.Fatalf("setup while pairing %+v", setup)
	}
	_, err = x.b.StartPairing(PairingRequest{Server: origin, Handle: handle, DeviceName: "laptop"})
	wantCode(t, err, CodeInvalid) // one pairing at a time
	polls := 0
	w.clock.onSleep = func() {
		polls++
		if polls == 2 {
			must(t, w.phone.approve(code.Code))
		}
	}
	must(t, x.b.AwaitPairing())
	if got := x.lockEvents(); !slices.Equal(got, []string{Unlocked}) {
		t.Fatalf("lock events %v", got)
	}
	setup, err = x.b.GetSetup()
	must(t, err)
	if setup.Kind != "ready" {
		t.Fatalf("setup after pairing %+v", setup)
	}
	status, err := x.b.GetSyncStatus()
	must(t, err)
	if status.State != "ok" || status.Device != "confirmed" || status.LastSync == nil || status.Problem != nil {
		t.Fatalf("status %+v", status)
	}
	// The device record holds no clear secret and the key store holds the platform secret.
	if len(x.store.secrets) != 1 {
		t.Fatalf("key store: %d secrets", len(x.store.secrets))
	}
	if !fileExists(x.dir + "/device") {
		t.Fatal("no device record")
	}

	// Lock drops the session; unlock asks the key store again (KS-2) and restores the device from the server.
	must(t, x.b.Lock())
	_, err = x.b.GetOverview()
	wantCode(t, err, CodeLocked)
	loads := x.store.loads
	must(t, x.b.Unlock())
	if x.store.loads != loads+1 {
		t.Fatal("unlock did not ask the key store")
	}
	must(t, x.b.Unlock()) // already unlocked: no second prompt
	if x.store.loads != loads+1 {
		t.Fatal("a second unlock asked again")
	}
	if got := x.lockEvents(); !slices.Equal(got, []string{Unlocked, Locked, Unlocked}) {
		t.Fatalf("lock events %v", got)
	}
	// A dismissed prompt stays locked.
	x.app.Lock()
	x.store.cancel = true
	wantCode(t, x.b.Unlock(), CodeCancelled)
	x.store.cancel = false
	must(t, x.b.Unlock())
}

func TestItemsReadOnlyBindings(t *testing.T) {
	w := newWorld(t)
	pv := w.phone.personal()
	mail, note := logs.NewID(), logs.NewID()
	w.phone.put(pv, mail, &items.Plain{Type: items.TypeLogin, Title: "Mail",
		URLs:   []string{"https://mail.example.org/login", "javascript:alert(1)"},
		Fields: []items.Field{{Kind: items.KindUsername, Value: "alice@example.org"}, {Kind: items.KindPassword, Value: "hunter2"}, {Kind: items.KindText, Label: "Kundennr.", Value: "42"}},
		TOTP:   &items.TOTP{Secret: []byte("12345678901234567890"), Issuer: "Mail"},
		Tags:   []string{"privat"}, Notes: "Notiz"})
	w.phone.put(pv, note, &items.Plain{Type: items.TypeNote, Title: "Zettel", Notes: "geheim"})
	x := w.desk()
	x.pair()

	ov, err := x.b.GetOverview()
	must(t, err)
	if ov.AllCount != 2 || len(ov.Vaults) != 1 || ov.Vaults[0].Section != "personal" || !ov.Vaults[0].Writable {
		t.Fatalf("overview %+v", ov)
	}
	if ov.SecurityAttention != 1 { // hunter2 is weak
		t.Fatalf("attention %d", ov.SecurityAttention)
	}
	list, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}, Filter: "all"})
	must(t, err)
	if len(list) != 2 || list[0].Title != "Mail" || list[1].Title != "Zettel" {
		t.Fatalf("list %+v", list)
	}
	m := list[0]
	if m.Subtitle != "alice@example.org" || m.CopyFieldID == nil || !slices.Contains(m.Badges, "2fa") ||
		!slices.Contains(m.Badges, "weak") || *m.Type != "login" {
		t.Fatalf("summary %+v", m)
	}
	// Lists carry no secret value at all.
	raw, _ := json.Marshal(list)
	if strings.Contains(string(raw), "hunter2") || strings.Contains(string(raw), "geheim") {
		t.Fatalf("list leaks a secret: %s", raw)
	}
	for _, q := range []struct {
		q    ListQuery
		want int
	}{
		{ListQuery{Scope: ListScope{Kind: "all"}, Text: "MAIL.example"}, 1},
		{ListQuery{Scope: ListScope{Kind: "all"}, Text: "privat"}, 1},
		{ListQuery{Scope: ListScope{Kind: "all"}, Text: "nothing"}, 0},
		{ListQuery{Scope: ListScope{Kind: "all"}, Filter: "note"}, 1},
		{ListQuery{Scope: ListScope{Kind: "all"}, Filter: "passkey"}, 0},
		{ListQuery{Scope: ListScope{Kind: "vault", VaultID: pv.String()}}, 2},
		{ListQuery{Scope: ListScope{Kind: "favorites"}}, 0},
		{ListQuery{Scope: ListScope{Kind: "recent"}}, 0},
	} {
		got, err := x.b.ListItems(q.q)
		must(t, err)
		if len(got) != q.want {
			t.Fatalf("%+v: %d items", q.q, len(got))
		}
	}
	_, err = x.b.ListItems(ListQuery{Scope: ListScope{Kind: "vault", VaultID: logs.NewID().String()}})
	wantCode(t, err, CodeNotFound)
	_, err = x.b.ListItems(ListQuery{Scope: ListScope{Kind: "vault", VaultID: "xyz"}})
	wantCode(t, err, CodeNotFound)
	_, err = x.b.ListItems(ListQuery{Scope: ListScope{Kind: "other"}})
	wantCode(t, err, CodeInvalid)

	d, err := x.b.GetItem(m.ID)
	must(t, err)
	raw, _ = json.Marshal(d)
	if strings.Contains(string(raw), "hunter2") || strings.Contains(string(raw), "1234567890") {
		t.Fatalf("detail leaks a secret: %s", raw)
	}
	if len(d.Fields) != 3 || d.Fields[1].Value != nil || !d.Fields[1].Concealed || *d.Fields[0].Value != "alice@example.org" ||
		*d.Fields[2].Label != "Kundennr." || d.Fields[0].Label != nil || *d.Notes != "Notiz" || *d.TOTP.Issuer != "Mail" ||
		d.TOTP.Account != nil || d.LastModified.By != handle || d.Versions != 1 || d.Sharing.Kind != "private" {
		t.Fatalf("detail %+v", d)
	}
	recent, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "recent"}})
	must(t, err)
	if len(recent) != 1 {
		t.Fatalf("recent %d", len(recent))
	}
	v, err := x.b.RevealField(m.ID, d.Fields[1].ID)
	must(t, err)
	if v != "hunter2" {
		t.Fatal(v)
	}
	for _, bad := range []string{"", "0", "1.1", "0.9", "0.-1", "0.x"} {
		_, err := x.b.RevealField(m.ID, bad)
		wantCode(t, err, CodeNotFound)
	}
	for _, bad := range []string{"", "x", pv.String() + ":zz", "zz:" + mail.String(), pv.String() + ":" + logs.NewID().String()} {
		_, err := x.b.GetItem(bad)
		wantCode(t, err, CodeNotFound)
	}

	// TOTP: RFC 6238 test vector seed, the code and its window.
	code, err := x.b.GetTotpCode(m.ID)
	must(t, err)
	if len(code.Code) != 6 || code.Period != 30 || code.ValidUntil%30000 != 0 || code.ValidUntil <= w.clock.Now().UnixMilli() {
		t.Fatalf("totp %+v", code)
	}
	_, err = x.b.GetTotpCode(list[1].ID)
	wantCode(t, err, CodeNotFound)

	// Copy writes the clipboard and clears it after 30 s, only if it still holds the value.
	res, err := x.b.CopyField(m.ID, d.Fields[1].ID)
	must(t, err)
	if res.ClearsAfterSeconds != 30 || x.clip.get() != "hunter2" {
		t.Fatalf("copy %+v %q", res, x.clip.get())
	}
	w.clock.advance(29 * time.Second)
	if x.clip.get() != "hunter2" {
		t.Fatal("cleared too early")
	}
	w.clock.advance(time.Second)
	if x.clip.get() != "" {
		t.Fatal("not cleared after 30 s")
	}
	_, err = x.b.CopyTotpCode(m.ID)
	must(t, err)
	must(t, x.clip.SetText("something the user copied"))
	w.clock.advance(31 * time.Second)
	if x.clip.get() != "something the user copied" {
		t.Fatal("cleared a value the app did not copy")
	}
	_, err = x.b.CopyTotpCode(list[1].ID)
	wantCode(t, err, CodeNotFound)
	_, err = x.b.CopyField(m.ID, "9.9")
	wantCode(t, err, CodeNotFound)
	x.clip.setErr = errInjected
	_, err = x.b.CopyField(m.ID, d.Fields[1].ID)
	wantCode(t, err, CodeUnavailable)
	x.clip.setErr = nil

	// URLs open only with http(s) and through the desktop.
	must(t, x.b.OpenUrl(m.ID, 0))
	if !slices.Equal(x.dt.opened, []string{"https://mail.example.org/login"}) {
		t.Fatalf("opened %v", x.dt.opened)
	}
	wantCode(t, x.b.OpenUrl(m.ID, 1), CodeInvalid)
	wantCode(t, x.b.OpenUrl(m.ID, 2), CodeNotFound)
	wantCode(t, x.b.OpenUrl(m.ID, -1), CodeNotFound)
	wantCode(t, x.b.OpenUrl("bad", 0), CodeNotFound)
	x.dt.openErr = errInjected
	wantCode(t, x.b.OpenUrl(m.ID, 0), CodeUnknown)

	pw, err := x.b.GeneratePassword()
	must(t, err)
	if len(pw) != 20 {
		t.Fatal(pw)
	}
	info, err := x.b.GetAppInfo()
	must(t, err)
	if info.Platform != "linux" || info.UnlockMethod != "polkit" || info.Preview {
		t.Fatalf("info %+v", info)
	}
	x.app.cfg.Platform = "mac"
	if info, err = x.b.GetAppInfo(); err != nil || info.Platform != "mac" || info.UnlockMethod != "touch-id" {
		t.Fatalf("info %+v %v", info, err)
	}
}

func TestLockClearsClipboardAndIdle(t *testing.T) {
	w, x := paired(t)
	list, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}})
	must(t, err)
	_, err = x.b.CopyField(list[0].ID, *list[0].CopyFieldID)
	must(t, err)
	must(t, x.b.Lock())
	if x.clip.get() != "" {
		t.Fatal("lock did not clear the clipboard")
	}
	must(t, x.b.Unlock())
	// Idle: every call restarts the timer; 5 minutes without a call lock.
	w.clock.advance(4 * time.Minute)
	_, err = x.b.GetOverview()
	must(t, err)
	w.clock.advance(4 * time.Minute)
	if x.app.LockState() != Unlocked {
		t.Fatal("locked although the UI was used")
	}
	w.clock.advance(time.Minute)
	if x.app.LockState() != Locked {
		t.Fatal("not locked after 5 idle minutes")
	}
	if got := x.lockEvents(); got[len(got)-1] != Locked {
		t.Fatalf("no lock event: %v", got)
	}
	// A stale idle timer does not lock a session that was used after it was started.
	must(t, x.b.Unlock())
	gen := x.app.idle.gen
	x.app.touch()
	x.app.idle.fire(gen)
	if x.app.LockState() != Unlocked {
		t.Fatal("a stale idle timer locked")
	}
	// Lock twice reports one change.
	n := len(x.lockEvents())
	x.app.Lock()
	x.app.Lock()
	if len(x.lockEvents()) != n+1 {
		t.Fatal("second lock reported a change")
	}
	x.app.touch() // locked: no timer
}
