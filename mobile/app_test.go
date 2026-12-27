package mobile

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/internal/keystore"
	"github.com/WayneNani/symbolon/internal/vaultapp"
)

func TestOpen(t *testing.T) {
	w := newWorld(t)
	keys, clip := newKeys(), &fakeClip{}
	cases := []struct {
		name string
		dir  string
		keys KeyStore
		clip Clipboard
		ok   bool
	}{
		{"relative dir", "files/symbolon", keys, clip, false},
		{"no key store", t.TempDir(), nil, clip, false},
		{"no clipboard", t.TempDir(), keys, nil, false},
		{"complete", t.TempDir(), keys, clip, true},
	}
	for _, c := range cases {
		app, err := open(c.dir, c.keys, c.clip, nil, nil, nil, &memNet{w: w}, w.clock)
		if !c.ok {
			wantCode(t, err, vaultapp.CodeInvalid)
			continue
		}
		must(t, err)
		if app.LockState() != StateLocked {
			t.Fatal("a new app is not locked")
		}
	}
	// The production constructor wires the real client; nothing connects before a call.
	app, err := Open(t.TempDir(), keys, clip, nil, nil, nil)
	must(t, err)
	s, err := app.Setup()
	must(t, err)
	if s.Kind != "new" {
		t.Fatalf("setup %+v", s)
	}
	if s.KeyStore != "android-keystore" {
		t.Fatalf("key store %q", s.KeyStore)
	}
}

func TestPairAndRead(t *testing.T) {
	w := newWorld(t)
	w.laptop.put(login("Mail", "https://mail.example.org/login", "alice@example.org", "mail-secret"),
		&items.Plain{Type: items.TypeLogin, Title: "Two factor", URLs: []string{"https://totp.example"},
			TOTP: &items.TOTP{Secret: []byte("12345678901234567890"), Issuer: "Example", Account: "alice"},
			Tags: []string{"work"}, Notes: "a note",
			Fields: []items.Field{{Kind: items.KindText, Label: "Customer", Value: "4711"}}})
	p := w.phone()
	p.pair()
	if p.app.LockState() != StateUnlocked {
		t.Fatal("not unlocked after pairing")
	}
	s, err := p.app.Setup()
	must(t, err)
	if s.Kind != "ready" {
		t.Fatalf("setup %+v", s)
	}
	st, err := p.app.SyncStatus()
	must(t, err)
	if st.State != "ok" {
		t.Fatalf("sync %+v", st)
	}
	if st.Device != "confirmed" {
		t.Fatalf("device %q", st.Device)
	}
	if st.LastSync == "" {
		t.Fatal("no last sync")
	}
	ov, err := p.app.Overview()
	must(t, err)
	if ov.AllCount != 2 {
		t.Fatalf("overview counts %d items", ov.AllCount)
	}
	if ov.Vaults.Len() != 1 {
		t.Fatalf("%d vaults", ov.Vaults.Len())
	}
	if v := ov.Vaults.Get(0); v.Section != "personal" || !v.Writable || v.ItemCount != 2 {
		t.Fatalf("vault %+v", v)
	}
	if ov.Vaults.Get(1) != nil {
		t.Fatal("a vault out of range")
	}

	list, err := p.app.ListItems("all", "", "mail", "")
	must(t, err)
	if list.Len() != 1 {
		t.Fatalf("search found %d items", list.Len())
	}
	mail := list.Get(0)
	if mail.Title != "Mail" || mail.Subtitle != "alice@example.org" || mail.Type != "login" {
		t.Fatalf("summary %+v", mail)
	}
	if mail.CopyFieldID == "" {
		t.Fatal("no copy field")
	}
	it, err := p.app.Item(mail.ID)
	must(t, err)
	if it.Fields.Len() != 2 {
		t.Fatalf("%d fields", it.Fields.Len())
	}
	pw := it.Fields.Get(1)
	if !pw.Concealed || pw.Value != "" {
		t.Fatalf("password field leaks: %+v", pw)
	}
	if it.URLs.Get(0) != "https://mail.example.org/login" || it.URLs.Get(1) != "" {
		t.Fatalf("urls %d", it.URLs.Len())
	}
	v, err := p.app.RevealField(mail.ID, pw.ID)
	must(t, err)
	if v != "mail-secret" {
		t.Fatal("wrong value revealed")
	}
	secs, err := p.app.CopyField(mail.ID, mail.CopyFieldID)
	must(t, err)
	if secs != 30 || p.clip.get() != "mail-secret" {
		t.Fatalf("copy: %d s", secs)
	}
	w.clock.advance(31 * time.Second)
	if p.clip.get() != "" {
		t.Fatal("the clipboard was not cleared")
	}
	must(t, p.app.OpenURL(mail.ID, 0))
	if !slices.Equal(p.urls.opened, []string{"https://mail.example.org/login"}) {
		t.Fatalf("opened %v", p.urls.opened)
	}
	must(t, p.app.SetFavorite(mail.ID, true))
	favs, err := p.app.ListItems("favorites", "", "", "all")
	must(t, err)
	if favs.Len() != 1 || !favs.Get(0).Favorite {
		t.Fatal("favourite not listed")
	}

	list, err = p.app.ListItems("vault", ov.Vaults.Get(0).ID, "", "login")
	must(t, err)
	if list.Len() != 2 {
		t.Fatalf("vault scope lists %d", list.Len())
	}
	two := list.Get(1)
	if !slices.Contains(two.Badges.v, "2fa") {
		t.Fatalf("badges %v", two.Badges.v)
	}
	it, err = p.app.Item(two.ID)
	must(t, err)
	if !it.HasTotp || it.TotpIssuer != "Example" || it.TotpAccount != "alice" {
		t.Fatalf("totp %+v", it)
	}
	if it.Notes != "a note" || it.Tags.Get(0) != "work" || it.Fields.Get(0).Label != "Customer" {
		t.Fatalf("detail %+v", it)
	}
	if it.Fields.Get(0).Value != "4711" || it.Versions != 1 || it.ModifiedBy != handle {
		t.Fatalf("detail %+v", it)
	}
	code, err := p.app.TotpCode(two.ID)
	must(t, err)
	if len(code.Code) != 6 || code.Period != 30 || code.ValidUntil <= 0 {
		t.Fatalf("totp %+v", code)
	}
	secs, err = p.app.CopyTotpCode(two.ID)
	must(t, err)
	if secs != 30 || p.clip.get() != code.Code {
		t.Fatal("totp not copied")
	}

	st, err = p.app.SyncNow()
	must(t, err)
	if st.Problem != "" || st.FailedVaults != 0 || st.MaintenancePending {
		t.Fatalf("sync %+v", st)
	}
}

// TestLocked checks that every call needs an unlocked app and that locking clears a copied value.
func TestLocked(t *testing.T) {
	w := newWorld(t)
	w.laptop.put(login("Mail", "https://mail.example.org", "alice", "pw"))
	p := w.phone()
	p.pair()
	list, err := p.app.ListItems("all", "", "", "")
	must(t, err)
	id := list.Get(0).ID
	_, err = p.app.CopyField(id, list.Get(0).CopyFieldID)
	must(t, err)
	p.app.Lock()
	if p.clip.get() != "" {
		t.Fatal("the lock did not clear the clipboard")
	}
	if !slices.Equal(p.lock.states, []string{StateUnlocked, StateLocked}) {
		t.Fatalf("lock events %v", p.lock.states)
	}
	calls := map[string]func() error{
		"SyncStatus":   func() error { _, err := p.app.SyncStatus(); return err },
		"SyncNow":      func() error { _, err := p.app.SyncNow(); return err },
		"Overview":     func() error { _, err := p.app.Overview(); return err },
		"SignInPlaces": func() error { _, err := p.app.SignInPlaces(); return err },
		"ListItems":    func() error { _, err := p.app.ListItems("all", "", "", ""); return err },
		"Item":         func() error { _, err := p.app.Item(id); return err },
		"RevealField":  func() error { _, err := p.app.RevealField(id, "0.1"); return err },
		"CopyField":    func() error { _, err := p.app.CopyField(id, "0.1"); return err },
		"TotpCode":     func() error { _, err := p.app.TotpCode(id); return err },
		"CopyTotpCode": func() error { _, err := p.app.CopyTotpCode(id); return err },
		"OpenURL":      func() error { return p.app.OpenURL(id, 0) },
		"SetFavorite":  func() error { return p.app.SetFavorite(id, true) },
		"Candidates":   func() error { _, err := p.app.AutofillCandidates("https://mail.example.org", ""); return err },
		"Login":        func() error { _, err := p.app.AutofillLogin(id, "https://mail.example.org", ""); return err },
	}
	for name, call := range calls {
		if err := call(); err == nil || err.Error() != string(vaultapp.CodeLocked) {
			t.Fatalf("%s while locked: %v", name, err)
		}
	}
	// Unlock asks the key store again; the idle timer locks after five minutes without a call.
	loads := p.keys.loads
	must(t, p.app.Unlock())
	if p.keys.loads != loads+1 {
		t.Fatal("unlock did not ask the key store")
	}
	w.clock.advance(5*time.Minute + time.Second)
	if p.app.LockState() != StateLocked {
		t.Fatal("no idle lock")
	}
}

func TestUnlockErrors(t *testing.T) {
	w := newWorld(t)
	p := w.phone()
	p.pair()
	p.app.Lock()
	cases := []struct {
		name  string
		err   error
		short bool
		down  bool
		code  vaultapp.Code
	}{
		{"cancelled", errors.New(KeyStoreCancelled), false, false, vaultapp.CodeCancelled},
		{"cancelled from Java", errors.New("java.lang.Exception: " + KeyStoreCancelled), false, false, vaultapp.CodeCancelled},
		{"key gone", errors.New("android.security.KeyStoreException: " + KeyStoreNotFound), false, false,
			vaultapp.CodeUnlockFailed},
		{"no key store", errors.New(KeyStoreUnavailable), false, false, vaultapp.CodeUnavailable},
		{"other", errors.New("javax.crypto.AEADBadTagException"), false, false, vaultapp.CodeUnlockFailed},
		{"code inside the message", errors.New(KeyStoreCancelled + " later"), false, false, vaultapp.CodeUnlockFailed},
		{"short secret", nil, true, false, vaultapp.CodeUnlockFailed},
		{"server down", nil, false, true, vaultapp.CodeUnknown},
	}
	for _, c := range cases {
		p.keys.loadErr, p.keys.short, p.net.down = c.err, c.short, c.down
		err := p.app.Unlock()
		wantCode(t, err, c.code)
		if p.app.LockState() != StateLocked {
			t.Fatalf("%s: unlocked", c.name)
		}
	}
	p.keys.loadErr, p.keys.short, p.net.down = nil, false, false
	must(t, p.app.Unlock())
}

func TestPairingErrors(t *testing.T) {
	w := newWorld(t)
	p := w.phone()
	p.keys.createErr = errors.New(KeyStoreCancelled)
	_, err := p.app.StartPairing(origin, handle, "Pixel")
	wantCode(t, err, vaultapp.CodeCancelled)
	p.keys.createErr = nil
	_, err = p.app.StartPairing("http://vault.example.org", handle, "Pixel")
	wantCode(t, err, vaultapp.CodeInvalid)
	// A key store that returns a short secret never reaches core/account.
	short := &shortCreate{fakeKeys: newKeys()}
	app, err := open(t.TempDir(), short, &fakeClip{}, nil, nil, nil, &memNet{w: w}, w.clock)
	must(t, err)
	_, err = app.StartPairing(origin, handle, "Pixel")
	wantCode(t, err, vaultapp.CodeUnlockFailed)
	// Started, then cancelled before anybody waits: the pairing and its key are dropped.
	code, err := p.app.StartPairing(origin, handle, "Pixel")
	must(t, err)
	s, err := p.app.Setup()
	must(t, err)
	if s.Kind != "pairing" || s.Code != code {
		t.Fatalf("setup %+v", s)
	}
	p.keys.deleteErr = errors.New(KeyStoreUnavailable)
	must(t, p.app.CancelPairing())
	if len(p.keys.secrets) != 0 {
		t.Fatal("the platform secret of a cancelled pairing was kept")
	}
	wantCode(t, p.app.AwaitPairing(), vaultapp.CodeInvalid)
	// An unreadable device record: Setup reports it.
	must(t, os.MkdirAll(p.dir, 0o700))
	must(t, os.WriteFile(filepath.Join(p.dir, "device"), []byte("garbage"), 0o600))
	_, err = p.app.Setup()
	wantCode(t, err, vaultapp.CodeUnlockFailed)
}

type shortCreate struct{ *fakeKeys }

func (s *shortCreate) Create(id string) ([]byte, error) {
	b, err := s.fakeKeys.Create(id)
	return b[:31], err
}

func TestStorage(t *testing.T) {
	for _, hw := range []bool{false, true} {
		w := newWorld(t)
		p := w.phone()
		p.keys.hardware = hw
		app, err := open(p.dir, p.keys, p.clip, nil, nil, nil, p.net, w.clock)
		must(t, err)
		p.app = app
		p.pair()
		_, err = w.laptop.eng.SyncAccount(w.ctx)
		must(t, err)
		want := logs.StorageSoftware
		if hw {
			want = logs.StorageHardware
		}
		var got []string
		for _, a := range w.laptop.d.Log().Authorities() {
			if a.Kind == logs.AuthorityDevice {
				got = append(got, a.Storage)
			}
		}
		if !slices.Equal(got, []string{logs.StorageSoftware, want}) {
			t.Fatalf("hardware %v: storage %v", hw, got)
		}
	}
}

func TestOpenURLWithoutOpener(t *testing.T) {
	w := newWorld(t)
	w.laptop.put(login("Mail", "https://mail.example.org", "alice", "pw"))
	p := w.phone()
	app, err := open(p.dir, p.keys, p.clip, nil, nil, nil, p.net, w.clock)
	must(t, err)
	p.app = app
	p.pair()
	list, err := app.ListItems("all", "", "", "")
	must(t, err)
	wantCode(t, app.OpenURL(list.Get(0).ID, 0), vaultapp.CodeUnavailable)
}

func TestListsOutOfRange(t *testing.T) {
	if (&ItemList{}).Get(0) != nil || (&FieldList{}).Get(-1) != nil || (&CandidateList{}).Get(1) != nil {
		t.Fatal("an element out of range")
	}
	if (&StringList{v: []string{"a"}}).Get(-1) != "" {
		t.Fatal("a string out of range")
	}
	if (&CandidateList{}).Len() != 0 || (&ItemList{}).Len() != 0 || (&StringList{}).Len() != 0 {
		t.Fatal("empty lists are not empty")
	}
}

// promptedKeys is a KeyStore whose Load waits for the user.
type promptedKeys struct {
	KeyStore
	open   chan struct{}
	answer chan []byte
}

func (p promptedKeys) Load(string) ([]byte, error) {
	close(p.open)
	return <-p.answer, nil
}

func TestKeyStoreAdapter(t *testing.T) { synctest.Test(t, testKeyStoreAdapter) }

func testKeyStoreAdapter(t *testing.T) {
	k := keyStore{newKeys()}
	if k.Kind() != "android-keystore" {
		t.Fatal(k.Kind())
	}
	_, err := k.Load(t.Context(), "x")
	if !errors.Is(err, keystore.ErrNotFound) {
		t.Fatal(err)
	}
	// 07 KS-5a: a lock while the prompt is open ends the wait, and the secret of the late answer is wiped.
	ctx, lock := context.WithCancel(t.Context())
	prompt := promptedKeys{open: make(chan struct{}), answer: make(chan []byte)}
	go func() {
		<-prompt.open
		lock()
	}()
	if _, err := (keyStore{prompt}).Load(ctx, "x"); !errors.Is(err, keystore.ErrCancelled) {
		t.Fatal(err)
	}
	late := bytes.Repeat([]byte{1}, keystore.SecretSize)
	prompt.answer <- late
	synctest.Wait()
	if !bytes.Equal(late, make([]byte, keystore.SecretSize)) {
		t.Fatal("the late secret is not wiped")
	}
	must(t, k.Delete(t.Context(), "x"))
	if !strings.HasPrefix(keystore.ErrCorrupt.Error(), "keystore") {
		t.Fatal("unexpected message")
	}
}
