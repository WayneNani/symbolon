package vaultapp

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/ctap/ctaptest"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

var badNames = []string{"", " \t", strings.Repeat("x", account.MaxName+1)}

// TestKeyNames (07 KS-9, 05 SH-8a): a key gets its name in the setup and keeps it on this device; once it is a key to the
// account its name is the account's, there and in the list of the devices, beside the name in the log.
func TestKeyNames(t *testing.T) {
	x := newKeyDesk(t, newWorld(t))
	_, err := x.b.NameSetupKey("", "k")
	wantCode(t, err, CodeNotFound) // no setup
	_, err = x.b.BeginKeySetup(newAccount(), false)
	must(t, err)
	st, err := x.b.EnrollSetupKey("")
	must(t, err)
	first := st.Keys[0].ID
	x.plug(x.plain)
	st, err = x.b.EnrollSetupKey("")
	must(t, err)
	second := st.Keys[1].ID
	_, err = x.b.NameSetupKey("nope", "k")
	wantCode(t, err, CodeNotFound)
	_, err = x.b.NameSetupKey(first, badNames[2])
	wantCode(t, err, CodeInvalid)
	st, err = x.b.NameSetupKey(second, "zweiter")
	must(t, err)
	if st.Keys[0].Name != "" || st.Keys[1].Name != "zweiter" {
		t.Fatalf("setup %+v", st)
	}
	_, err = x.b.RemoveSetupKey(second)
	must(t, err)
	if len(x.app.onboard.names) != 0 {
		t.Fatal("the name of a removed key stays")
	}
	_, err = x.b.NameSetupKey(first, "falsch")
	must(t, err)
	st, err = x.b.NameSetupKey(first, "")
	must(t, err)
	if st.Keys[0].Name != "" {
		t.Fatalf("name not taken away: %+v", st)
	}
	_, err = x.b.NameSetupKey(first, " USB-C ")
	must(t, err)
	sheet, err := x.b.FinishKeySetup()
	must(t, err)
	_, err = x.b.ConfirmAccount(sheet.Codes[0])
	must(t, err)
	x.plug(x.confirmed)
	name := func(want string) string {
		t.Helper()
		st, err := x.b.GetSecurityKey()
		must(t, err)
		if len(st.Keys) != 1 || st.Keys[0].Name != want {
			t.Fatalf("keys %+v, want %q", st.Keys, want)
		}
		return st.Keys[0].ID
	}
	relock := func() {
		t.Helper()
		must(t, x.b.Lock())
		st, err := x.b.GetSecurityKey()
		must(t, err)
		for _, k := range st.Keys {
			if k.Name != "" {
				t.Fatalf("a locked app shows the name %q", k.Name)
			}
		}
		must(t, x.b.UnlockWithSecurityKey(""))
	}
	relock()
	id := name("USB-C")

	for _, bad := range badNames {
		wantCode(t, x.b.RenameSecurityKey(id, bad), CodeInvalid)
	}
	wantCode(t, x.b.RenameSecurityKey("nope", "k"), CodeNotFound)
	put := replaceDir(t, filepath.Join(x.dir, fileKeyChecks))
	if err := x.b.RenameSecurityKey(id, "verloren"); err == nil {
		t.Fatal("renamed without a file")
	}
	delete(x.app.s.keyNames, logs.HashOf(x.app.s.rec.SecurityKeys[0].Credential))
	if err := x.b.RenameSecurityKey(id, "verloren"); err == nil {
		t.Fatal("renamed without a file")
	}
	put()
	name("")
	must(t, x.b.RenameSecurityKey(id, "Schlüsselbund"))
	relock()
	name("Schlüsselbund")

	// In the account the key is called as on this device.
	must(t, x.register("ohne Namen"))
	id = name("Schlüsselbund")
	must(t, x.b.RenameSecurityKey(id, "Zuhause"))
	relock() // the anchor goes, and the name it had
	name("Zuhause")
	if len(x.app.s.keyNames) != 0 {
		t.Fatalf("names %v", x.app.s.keyNames)
	}
	report, err := x.b.GetSecurityReport()
	must(t, err)
	pk := passkeys(x)[0].ID.String()
	i := slices.IndexFunc(report.Devices, func(d DeviceView) bool { return d.ID == pk })
	if i < 0 || report.Devices[i].Name != "Zuhause" || report.Devices[i].Registered != "Schlüsselbund" {
		t.Fatalf("devices %+v", report.Devices)
	}
	unknown := logs.NewID()
	if got := x.app.s.keyName(securityKeyRecord{Authority: &unknown}); got != "" {
		t.Fatalf("name %q of no authority", got)
	}
}

// TestRenameDevice (05 SH-8a): every own device sees the new name; the plan of a removal shows the one in the log too, and
// warnings show only that. A device goes by its name in the log again when it gets that one.
func TestRenameDevice(t *testing.T) {
	w, x, _ := secretsWorld(t)
	phone := w.phone.d.Authority().String()
	for _, bad := range badNames {
		wantCode(t, x.b.RenameDevice(phone, bad), CodeInvalid)
	}
	for _, id := range []string{"zz", logs.NewID().String()} {
		wantCode(t, x.b.RenameDevice(id, "k"), CodeNotFound)
	}
	names := func(name, registered string) {
		t.Helper()
		p, err := x.b.GetRemovalPlan(phone)
		must(t, err)
		if p.Name != name || p.Registered != registered {
			t.Fatalf("plan %+v", p)
		}
	}
	names("phone", "")
	must(t, x.b.RenameDevice(phone, "Pixel"))
	must(t, x.b.RenameDevice(phone, "Pixel 8a"))
	names("Pixel 8a", "phone")
	if got := x.app.s.records(devicelayer.TagAuthority); len(got) != 1 {
		t.Fatalf("records %+v", got)
	}
	au, err := x.app.s.active(phone)
	must(t, err)
	if got := x.app.s.authorityName(au); got != "phone" {
		t.Fatalf("a warning would show %q", got)
	}
	must(t, x.b.RenameDevice(phone, "phone"))
	names("phone", "")
	must(t, x.b.RenameDevice(x.app.s.d.Authority().String(), "PC")) // also this one
	must(t, x.b.RemoveDevice(phone))
	wantCode(t, x.b.RenameDevice(phone, "k"), CodeNotFound)
	must(t, x.b.Lock())
	wantCode(t, x.b.RenameDevice(phone, "k"), CodeLocked)
}

// TestTouches (07 KS-9, KS-14c): the app hears of every touch of a ceremony with its number; the probe unlock is the fourth
// also with a key that needs no touch for the measurement.
func TestTouches(t *testing.T) {
	_, x := paired(t)
	var got []int
	x.app.cfg.OnTouch = func(n int) { got = append(got, n) }
	for _, c := range []struct {
		key  ctaptest.Config
		want []int
	}{
		{ctaptest.Config{BuiltInUV: true}, []int{1, 2, 3, 4, 0}},
		{ctaptest.Config{BuiltInUV: true, AlwaysUV: true}, []int{1, 2, 4, 0}},
	} {
		got = nil
		x.app.cfg.SecurityKeys = ctaptest.New(c.key).Opener()
		must(t, x.b.EnrollSecurityKey(""))
		if !slices.Equal(got, c.want) {
			t.Fatalf("touches %v, want %v", got, c.want)
		}
	}
	got = nil
	must(t, x.b.Lock())
	must(t, x.b.UnlockWithSecurityKey(""))
	if !slices.Equal(got, []int{1, 0}) {
		t.Fatalf("touches of an unlock %v", got)
	}
}

// TestNoAccountKey (05 SK-7): a sign-in to an account without a key says so before the user touches a key for the new device,
// and keeps the keys that are there when it turns out later.
func TestNoAccountKey(t *testing.T) {
	w := newWorld(t)
	x, _ := keyAccountSheet(t, w)
	y := joiner(t, w, x, true)
	req := RecoveryRequest{Server: origin, Handle: "carol", DeviceName: "tablet"}
	for _, h := range []loginHooks{{beginErr: sync.ErrNotFound}, {creds: func([]client.WebAuthnCredential) []client.WebAuthnCredential {
		return []client.WebAuthnCredential{{ID: []byte("login only")}}
	}}} {
		w.net.wl = h
		_, err := y.b.BeginKeySignIn(req, false)
		wantCode(t, err, CodeNoAccountKey)
		if y.app.onboard != nil {
			t.Fatal("begun")
		}
		w.net.wl = loginHooks{}
		_, err = y.b.BeginKeySignIn(req, false)
		must(t, err)
		_, err = y.b.EnrollSetupKey("")
		must(t, err)
		w.net.wl = h
		wantCode(t, y.b.FinishKeySignIn(""), CodeNoAccountKey)
		if len(y.app.onboard.keys) != 1 {
			t.Fatal("the keys are gone")
		}
		must(t, y.app.CancelSetup(t.Context()))
	}
}
