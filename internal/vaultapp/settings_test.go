package vaultapp

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/health"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

// fakeRange is the range service of the breach check: per password a breach count, padding for everything else.
type fakeRange struct {
	counts map[string]uint64
	fail   error
	asked  []string
}

func (f *fakeRange) Range(_ context.Context, prefix string) ([]byte, error) {
	f.asked = append(f.asked, prefix)
	if f.fail != nil {
		return nil, f.fail
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s:0\r\n", strings.Repeat("F", 35))
	for pw, c := range f.counts {
		d := crypto.PwnedDigest([]byte(pw))
		if d[:health.PrefixSize] == prefix {
			fmt.Fprintf(&b, "%s:%d\r\n", d[health.PrefixSize:], c)
		}
	}
	return []byte(b.String()), nil
}

// TestSettings (OI-75): defaults, bounds, persistence under K_state across a lock, and the effect on the idle lock
// and the clipboard.
func TestSettings(t *testing.T) {
	w, x := paired(t)
	st, err := x.b.GetSettings()
	must(t, err)
	if st != (Settings{IdleLockMinutes: 5, ClipboardSeconds: 30}) {
		t.Fatalf("defaults %+v", st)
	}
	for _, bad := range []Settings{{IdleLockMinutes: 0, ClipboardSeconds: 30}, {IdleLockMinutes: 61, ClipboardSeconds: 30},
		{IdleLockMinutes: 5, ClipboardSeconds: 9}, {IdleLockMinutes: 5, ClipboardSeconds: 121}} {
		wantCode(t, x.b.SetSettings(bad), CodeInvalid)
	}
	must(t, x.b.SetSettings(Settings{IdleLockMinutes: 2, ClipboardSeconds: 10, BreachCheck: true, BreachAvailable: true}))
	d, err := firstItem(x)
	must(t, err)
	c, err := x.b.CopyField(d.ID, d.Fields[1].ID)
	must(t, err)
	if c.ClearsAfterSeconds != 10 {
		t.Fatalf("copy %+v", c)
	}
	w.clock.advance(10 * time.Second)
	if x.clip.get() != "" {
		t.Fatal("the clipboard was not cleared after 10 s")
	}
	w.clock.advance(2 * time.Minute)
	if x.app.LockState() != Locked {
		t.Fatal("not locked after 2 minutes")
	}
	must(t, x.b.Unlock())
	st, err = x.b.GetSettings()
	must(t, err)
	if st != (Settings{IdleLockMinutes: 2, ClipboardSeconds: 10, BreachCheck: true}) {
		t.Fatalf("after unlocking %+v", st)
	}
	r, err := x.b.GetSecurityReport()
	must(t, err)
	if r.BreachCheck.Status != "skipped" { // no client in this app
		t.Fatalf("breach %+v", r.BreachCheck)
	}
	must(t, x.b.SetSettings(Settings{IdleLockMinutes: 5, ClipboardSeconds: 30}))
	if r, _ := x.b.GetSecurityReport(); r.BreachCheck.Status != "off" {
		t.Fatalf("breach %+v", r.BreachCheck)
	}

	// A settings file that does not open stops the unlock (it was not written by this device).
	if err := x.b.Lock(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(x.dir, fileSettings)
	raw, err := os.ReadFile(path)
	must(t, err)
	raw[len(raw)-1] ^= 1
	must(t, os.WriteFile(path, raw, 0o600))
	wantCode(t, x.b.Unlock(), CodeUnknown)
	must(t, os.WriteFile(path, make([]byte, settingsMaxBytes+1), 0o600))
	wantCode(t, x.b.Unlock(), CodeUnknown)
	must(t, os.Remove(path))
	must(t, os.Mkdir(path, 0o700)) // a directory cannot be read
	if err := x.b.Unlock(); err == nil {
		t.Fatal("unlocked with an unreadable settings file")
	}
	must(t, os.Remove(path))
	must(t, x.b.Unlock())
	_, err = x.b.GetSettings()
	must(t, err)
	must(t, os.Mkdir(path, 0o700)) // the file cannot be written
	if err := x.b.SetSettings(Settings{IdleLockMinutes: 3, ClipboardSeconds: 30}); err == nil {
		t.Fatal("stored settings over a directory")
	}
	must(t, os.Remove(path))
	if err := x.b.Lock(); err != nil {
		t.Fatal(err)
	}
	_, err = x.b.GetSettings()
	wantCode(t, err, CodeLocked)
	wantCode(t, x.b.SetSettings(st), CodeLocked)
}

// TestSettingsFile: a decrypting file with a wrong version, wrong encoding or values out of bounds is refused.
func TestSettingsFile(t *testing.T) {
	_, x := paired(t)
	s := x.app.s
	for _, pt := range [][]byte{{0xff}, mustCBOR(t, settingsWire{V: 2, Idle: 5, Clipboard: 30}),
		mustCBOR(t, settingsWire{V: 1, Idle: 1 << 40, Clipboard: 30})} {
		ct, err := crypto.CAEADSeal(s.sk, "client-state", s.settingsAD(), pt)
		must(t, err)
		must(t, x.app.files().Save(fileSettings, ct))
		if err := s.loadSettings(); err == nil {
			t.Fatalf("settings %x accepted", pt)
		}
	}
}

// TestBreachCheck (spec/10 §5): with the setting on, the report checks the passwords by prefix only and counts the
// exposed ones; a failing service gives an incomplete check; the result is kept until the index changes.
func TestBreachCheck(t *testing.T) {
	w := newWorld(t)
	_, x := w, w.desk()
	f := &fakeRange{counts: map[string]uint64{"correct horse battery staple 42!": 7}}
	x.app.cfg.Breach = f
	w.phone.put(w.phone.personal(), logs.NewID(), &items.Plain{Type: items.TypeLogin, Title: "Mail",
		Fields: []items.Field{{Kind: items.KindPassword, Value: "correct horse battery staple 42!"}}})
	x.pair()
	st, err := x.b.GetSettings()
	must(t, err)
	if !st.BreachAvailable || st.BreachCheck {
		t.Fatalf("settings %+v", st)
	}
	st.BreachCheck = true
	must(t, x.b.SetSettings(st))
	r, err := x.b.GetSecurityReport()
	must(t, err)
	if r.BreachCheck.Status != "checked" || r.Exposed != 1 || len(f.asked) != 1 || len(f.asked[0]) != health.PrefixSize {
		t.Fatalf("report %+v, asked %v", r.BreachCheck, f.asked)
	}
	if _, err := x.b.GetSecurityReport(); err != nil || len(f.asked) != 1 {
		t.Fatal("the result was not kept")
	}
	_, err = x.b.SyncNow()
	must(t, err)
	f.fail = errInjected
	if r, _ := x.b.GetSecurityReport(); r.BreachCheck.Status != "incomplete" {
		t.Fatalf("report %+v", r.BreachCheck)
	}
}

func mustCBOR(t *testing.T, v any) []byte {
	t.Helper()
	b, err := cbor.Marshal(v)
	must(t, err)
	return b
}

// enableBreach gives the app a range service and switches the breach check on.
func enableBreach(t *testing.T, x *desk, f *fakeRange) {
	t.Helper()
	x.app.cfg.Breach = f
	x.app.mu.Lock()
	x.app.s.settings.BreachAvailable = true
	x.app.mu.Unlock()
	must(t, x.b.SetSettings(Settings{IdleLockMinutes: 5, ClipboardSeconds: 30, BreachCheck: true}))
}
