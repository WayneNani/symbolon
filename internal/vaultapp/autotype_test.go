package vaultapp

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	stdsync "sync"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/autotype"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// fakeTyper is the desktop's portal and window (spec/25): it records consent, hiding and keys, and lets a test act
// at each of them.
type fakeTyper struct {
	mu          stdsync.Mutex
	unavailable string
	openErr     error
	keyErr      error
	focused     bool
	opens       int
	closes      int
	hides       int
	keys        []uint32 // pressed keysyms, in order
	log         []string // "open", "hide", "key", "close"
	onOpen      func()
	onKey       func(n int)
	ignoreCtx   bool // Open answers without looking at its context
}

func (f *fakeTyper) Unavailable() string { return f.unavailable }

func (f *fakeTyper) Open(ctx context.Context) error {
	f.mu.Lock()
	f.opens++
	f.log = append(f.log, "open")
	hook := f.onOpen
	f.mu.Unlock()
	if hook != nil {
		hook()
	}
	if f.ignoreCtx {
		return f.openErr
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return f.openErr
}

func (f *fakeTyper) Key(_ context.Context, keysym uint32, pressed bool) error {
	f.mu.Lock()
	if !pressed {
		f.mu.Unlock()
		return nil
	}
	f.keys = append(f.keys, keysym)
	f.log = append(f.log, "key")
	n := len(f.keys)
	hook := f.onKey
	f.mu.Unlock()
	if hook != nil {
		hook(n)
	}
	return f.keyErr
}

func (f *fakeTyper) Close() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closes++
	f.log = append(f.log, "close")
}

func (f *fakeTyper) Hide() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hides++
	f.log = append(f.log, "hide")
}

func (f *fakeTyper) Focused() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.focused
}

func (f *fakeTyper) typed() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []rune
	for _, k := range f.keys {
		switch k {
		case autotype.KeyTab:
			out = append(out, '⇥')
		case autotype.KeyReturn:
			out = append(out, '⏎')
		default:
			if k > 0x01000000 {
				k -= 0x01000000
			}
			out = append(out, rune(k))
		}
	}
	return string(out)
}

// typingDesk is a paired app with a fake typer and Auto-Type switched on.
func typingDesk(t *testing.T) (*world, *desk, *fakeTyper, ItemDetail) {
	t.Helper()
	w, x := paired(t)
	ft := &fakeTyper{}
	x.app.cfg.AutoType = ft
	must(t, x.b.SetAutoTypeEnabled(true))
	d, err := firstItem(x)
	must(t, err)
	return w, x, ft, d
}

func TestAutoTypeDefaults(t *testing.T) {
	_, x := paired(t)
	st, err := x.b.GetAutoType()
	must(t, err)
	if st != (AutoTypeStatus{Reason: "unsupported", DefaultSequence: autotype.Default, CountdownSeconds: 3}) {
		t.Fatalf("status %+v", st)
	}
	wantCode(t, x.b.SetAutoTypeEnabled(true), CodeUnavailable)
	d, err := firstItem(x)
	must(t, err)
	_, err = x.b.AutoType(d.ID)
	wantCode(t, err, CodeUnavailable)
	ft := &fakeTyper{}
	x.app.cfg.AutoType = ft
	st, err = x.b.GetAutoType()
	must(t, err)
	if st.Enabled || !st.Available || st.Reason != "" {
		t.Fatalf("status %+v", st)
	}
	// Off by default (TY-1): nothing is asked or typed.
	_, err = x.b.AutoType(d.ID)
	wantCode(t, err, CodeUnavailable)
	if ft.opens != 0 {
		t.Fatal("asked for consent while off")
	}
	must(t, x.b.SetAutoTypeEnabled(true))
	ft.unavailable = "x11"
	st, err = x.b.GetAutoType()
	must(t, err)
	if !st.Enabled || st.Available || st.Reason != "x11" {
		t.Fatalf("status %+v", st)
	}
	_, err = x.b.AutoType(d.ID)
	wantCode(t, err, CodeUnavailable)
	if err := x.b.Lock(); err != nil {
		t.Fatal(err)
	}
	_, err = x.b.GetAutoType()
	wantCode(t, err, CodeLocked)
	wantCode(t, x.b.SetAutoTypeEnabled(false), CodeLocked)
	_, err = x.b.GetItemAutoType(d.ID)
	wantCode(t, err, CodeLocked)
	wantCode(t, x.b.SetItemAutoType(d.ID, ""), CodeLocked)
	_, err = x.b.AutoType(d.ID)
	wantCode(t, err, CodeLocked)
	must(t, x.b.CancelAutoType())
}

func TestAutoTypeRun(t *testing.T) {
	w, x, ft, d := typingDesk(t)
	must(t, x.b.SetSettings(Settings{IdleLockMinutes: 60, ClipboardSeconds: 30}))
	r, err := x.b.AutoType(d.ID)
	must(t, err)
	if r != (AutoTypeResult{Outcome: "typed", Tokens: 4}) {
		t.Fatalf("result %+v", r)
	}
	if got := ft.typed(); got != "alice@example.org⇥correct horse battery staple 42!⏎" {
		t.Fatalf("typed %q", got)
	}
	// Consent first, then the window hides, then the keys (TY-10, TY-13).
	if !slices.Equal(ft.log[:3], []string{"open", "hide", "key"}) {
		t.Fatalf("order %v", ft.log[:3])
	}
	// The portal session stays for TY-11's idle time, then closes; a run in between restarts the time.
	w.clock.advance(autoTypeSessionIdle - time.Second)
	if ft.closes != 0 {
		t.Fatal("closed early")
	}
	_, err = x.b.AutoType(d.ID)
	must(t, err)
	w.clock.advance(2 * time.Second)
	if ft.closes != 0 {
		t.Fatal("the old timer closed the session")
	}
	w.clock.advance(autoTypeSessionIdle)
	if ft.closes != 1 {
		t.Fatalf("%d closes", ft.closes)
	}
	// Switching off closes the session (TY-1).
	must(t, x.b.SetAutoTypeEnabled(false))
	if ft.closes != 2 {
		t.Fatalf("%d closes", ft.closes)
	}
	// The lock closes it as well (TY-11).
	must(t, x.b.SetAutoTypeEnabled(true))
	if err := x.b.Lock(); err != nil {
		t.Fatal(err)
	}
	if ft.closes != 3 {
		t.Fatalf("%d closes", ft.closes)
	}
}

func TestAutoTypeSequences(t *testing.T) {
	w, x, ft, d := typingDesk(t)
	it, err := x.b.GetItemAutoType(d.ID)
	must(t, err)
	if it != (ItemAutoType{Sequence: autotype.Default}) {
		t.Fatalf("item %+v", it)
	}
	for _, bad := range []string{"{CMD}", "text", "{TAB}"} {
		wantCode(t, x.b.SetItemAutoType(d.ID, bad), CodeInvalid)
	}
	wantCode(t, x.b.SetItemAutoType("nope", "{PASSWORD}"), CodeNotFound)
	_, err = x.b.GetItemAutoType("nope")
	wantCode(t, err, CodeNotFound)
	must(t, x.b.SetItemAutoType(d.ID, "{PASSWORD}{DELAY:100}{ENTER}"))
	it, err = x.b.GetItemAutoType(d.ID)
	must(t, err)
	if it != (ItemAutoType{Sequence: "{PASSWORD}{DELAY:100}{ENTER}", Custom: true}) {
		t.Fatalf("item %+v", it)
	}
	r, err := x.b.AutoType(d.ID)
	must(t, err)
	if r.Tokens != 3 || ft.typed() != "correct horse battery staple 42!⏎" {
		t.Fatalf("%+v %q", r, ft.typed())
	}
	// Device-local and sealed (CS-17): kept over a lock.
	if err := x.b.Lock(); err != nil {
		t.Fatal(err)
	}
	must(t, x.b.Unlock())
	it, err = x.b.GetItemAutoType(d.ID)
	must(t, err)
	st, err := x.b.GetAutoType()
	must(t, err)
	if !it.Custom || !st.Enabled {
		t.Fatalf("after unlock %+v %+v", it, st)
	}
	// The default and "" remove the item's own sequence.
	must(t, x.b.SetItemAutoType(d.ID, autotype.Default))
	if it, _ := x.b.GetItemAutoType(d.ID); it.Custom {
		t.Fatal("default kept as custom")
	}
	must(t, x.b.SetItemAutoType(d.ID, "{USERNAME}"))
	must(t, x.b.SetItemAutoType(d.ID, ""))
	if it, _ := x.b.GetItemAutoType(d.ID); it.Custom {
		t.Fatal("reset kept the sequence")
	}
	// A sequence of an item the device no longer has is dropped at the next write (TY-2).
	must(t, x.b.SetItemAutoType(d.ID, "{USERNAME}"))
	k, err := parseItemID(d.ID)
	must(t, err)
	x.app.mu.Lock()
	e := x.app.s.entries[k]
	delete(x.app.s.entries, k)
	x.app.mu.Unlock()
	must(t, x.b.SetAutoTypeEnabled(true))
	x.app.mu.Lock()
	x.app.s.entries[k] = e
	_, kept := x.app.s.autoType.seqs[k]
	x.app.mu.Unlock()
	if kept {
		t.Fatal("sequence of a missing item kept")
	}
	_ = w
}

func TestAutoTypeValues(t *testing.T) {
	w, x, ft, _ := typingDesk(t)
	put := func(p *items.Plain) string {
		t.Helper()
		id := logs.NewID()
		w.phone.put(w.phone.personal(), id, p)
		_, err := x.b.SyncNow()
		must(t, err)
		return w.phone.personal().String() + ":" + id.String()
	}
	// A newline in a value would press Enter (TY-6): refused, nothing asked or typed.
	nl := put(&items.Plain{Type: items.TypeLogin, Title: "NL", Fields: []items.Field{
		{Kind: items.KindUsername, Value: "bob"}, {Kind: items.KindPassword, Value: "a\nrm -rf ~"}}})
	_, err := x.b.AutoType(nl)
	wantCode(t, err, CodeInvalid)
	// No password (TY-5).
	nopw := put(&items.Plain{Type: items.TypeLogin, Title: "NoPW", Fields: []items.Field{
		{Kind: items.KindUsername, Value: "bob"}}})
	_, err = x.b.AutoType(nopw)
	wantCode(t, err, CodeNotFound)
	if ft.opens != 0 || len(ft.keys) != 0 {
		t.Fatal("a refused run asked or typed")
	}
	// TOTP (computed in Go, TY-5) and an item without one.
	totp := put(&items.Plain{Type: items.TypeLogin, Title: "OTP", TOTP: &items.TOTP{Secret: []byte("12345678901234567890")}})
	must(t, x.b.SetItemAutoType(totp, "{TOTP}{ENTER}"))
	code, err := x.b.GetTotpCode(totp)
	must(t, err)
	r, err := x.b.AutoType(totp)
	must(t, err)
	if r.Tokens != 2 || ft.typed() != code.Code+"⏎" {
		t.Fatalf("%+v %q (code %s)", r, ft.typed(), code.Code)
	}
	must(t, x.b.SetItemAutoType(nopw, "{TOTP}"))
	_, err = x.b.AutoType(nopw)
	wantCode(t, err, CodeNotFound)
	_, err = x.b.AutoType("nope")
	wantCode(t, err, CodeNotFound)
}

func TestAutoTypeConsent(t *testing.T) {
	_, x, ft, d := typingDesk(t)
	cases := []struct {
		err  error
		code Code
	}{
		{autotype.ErrDenied, CodeCancelled},
		{context.DeadlineExceeded, CodeCancelled},
		{autotype.ErrUnavailable, CodeUnavailable},
	}
	for i, c := range cases {
		ft.openErr = c.err
		_, err := x.b.AutoType(d.ID)
		wantCode(t, err, c.code)
		if ft.closes != i+1 || ft.hides != 0 || len(ft.keys) != 0 {
			t.Fatalf("%v: closes %d hides %d keys %d", c.err, ft.closes, ft.hides, len(ft.keys))
		}
	}
	// A lock while the dialog is open: the run is aborted, nothing typed.
	ft.openErr = nil
	ft.onOpen = func() { x.app.Lock() }
	r, err := x.b.AutoType(d.ID)
	must(t, err)
	if r != (AutoTypeResult{Outcome: "aborted", Reason: "locked"}) || ft.hides != 0 {
		t.Fatalf("result %+v", r)
	}
	// The portal answers after the lock anyway: the values are not resolved again.
	must(t, x.b.Unlock())
	ft.ignoreCtx = true
	_, err = x.b.AutoType(d.ID)
	wantCode(t, err, CodeLocked)
	if len(ft.keys) != 0 {
		t.Fatal("typed after a lock")
	}
}

func TestAutoTypeAbort(t *testing.T) {
	w, x, ft, d := typingDesk(t)
	// A lock during the countdown (TY-13, TY-15).
	w.clock.onSleep = func() { w.clock.onSleep = nil; x.app.Lock() }
	r, err := x.b.AutoType(d.ID)
	must(t, err)
	if r != (AutoTypeResult{Outcome: "aborted", Reason: "locked"}) || len(ft.keys) != 0 {
		t.Fatalf("result %+v keys %d", r, len(ft.keys))
	}
	must(t, x.b.Unlock())
	// The app's own window has the focus (TY-14): nothing typed.
	ft.focused = true
	r, err = x.b.AutoType(d.ID)
	must(t, err)
	if r.Reason != "focus" || len(ft.keys) != 0 {
		t.Fatalf("result %+v", r)
	}
	ft.focused = false
	// Cancel during typing; a second run meanwhile is refused.
	ft.onKey = func(n int) {
		if n == 3 {
			_, err := x.b.AutoType(d.ID)
			wantCode(t, err, CodeInvalid)
			must(t, x.b.CancelAutoType())
		}
	}
	r, err = x.b.AutoType(d.ID)
	must(t, err)
	if r != (AutoTypeResult{Outcome: "aborted", Reason: "cancelled"}) || len(ft.keys) != 3 {
		t.Fatalf("result %+v keys %d", r, len(ft.keys))
	}
	// The portal closed the session.
	ft.onKey, ft.keys = nil, nil
	ft.keyErr = autotype.ErrClosed
	r, err = x.b.AutoType(d.ID)
	must(t, err)
	if r.Reason != "closed" || len(ft.keys) != 1 {
		t.Fatalf("result %+v keys %d", r, len(ft.keys))
	}
}

func TestAutoTypeQuota(t *testing.T) {
	_, x, ft, d := typingDesk(t)
	_, err := x.b.AutoType(d.ID)
	must(t, err)
	for {
		if _, err := x.b.RevealField(d.ID, d.Fields[1].ID); err != nil {
			break
		}
	}
	// A run counts against the reveal quota (TY-9).
	_, err = x.b.AutoType(d.ID)
	wantCode(t, err, CodeQuota)
	if ft.opens != 1 {
		t.Fatalf("%d opens", ft.opens)
	}
}

// TestAutoTypeFile (TY-3, CS-17): the file is strict; anything that does not open, decode or validate stops the
// session from opening.
func TestAutoTypeFile(t *testing.T) {
	_, x, _, _ := typingDesk(t)
	s := x.app.s
	path := filepath.Join(x.dir, fileAutoType)
	seq := func(v, i byte, q string) autoTypeSeqWire {
		return autoTypeSeqWire{Vault: [16]byte{v}, Item: [16]byte{i}, Seq: q}
	}
	good := autoTypeWire{V: 1, Enabled: true, Sequences: []autoTypeSeqWire{seq(1, 1, "{PASSWORD}"), seq(1, 2, "{TOTP}")}}
	st, err := decodeAutoType(mustCBOR(t, good))
	must(t, err)
	if !st.enabled || len(st.seqs) != 2 {
		t.Fatalf("decoded %+v", st)
	}
	many := autoTypeWire{V: 1, Sequences: make([]autoTypeSeqWire, autoTypeMaxEntries+1)}
	for i := range many.Sequences {
		many.Sequences[i] = seq(byte(i>>8), byte(i), "{PASSWORD}")
	}
	bad := [][]byte{
		{0xff},
		mustCBOR(t, autoTypeWire{V: 2, Sequences: []autoTypeSeqWire{}}),
		mustCBOR(t, many),
		mustCBOR(t, autoTypeWire{V: 1, Sequences: []autoTypeSeqWire{seq(1, 2, "{TOTP}"), seq(1, 1, "{TOTP}")}}),
		mustCBOR(t, autoTypeWire{V: 1, Sequences: []autoTypeSeqWire{seq(1, 1, "{TOTP}"), seq(1, 1, "{TOTP}")}}),
		mustCBOR(t, autoTypeWire{V: 1, Sequences: []autoTypeSeqWire{seq(1, 1, "{CMD}")}}),
	}
	for _, pt := range bad {
		if _, err := decodeAutoType(pt); err == nil {
			t.Fatalf("file %x accepted", pt)
		}
		ct, err := crypto.CAEADSeal(s.sk, "client-state", s.autoTypeAD(), pt)
		must(t, err)
		must(t, x.app.files().Save(fileAutoType, ct))
		if err := s.loadAutoType(); !errors.Is(err, sync.ErrState) {
			t.Fatalf("file %x: %v", pt, err)
		}
	}
	must(t, os.WriteFile(path, []byte("not sealed"), 0o600))
	if err := s.loadAutoType(); !errors.Is(err, sync.ErrState) {
		t.Fatal(err)
	}
	must(t, os.WriteFile(path, make([]byte, autoTypeMaxBytes+1), 0o600))
	if err := s.loadAutoType(); !errors.Is(err, sync.ErrState) {
		t.Fatal(err)
	}
	if err := x.b.Lock(); err != nil {
		t.Fatal(err)
	}
	if err := x.b.Unlock(); err == nil {
		t.Fatal("unlocked with an unreadable Auto-Type file")
	}
	must(t, os.Remove(path))
	must(t, os.Mkdir(path, 0o700)) // a directory cannot be read as the file
	if err := x.b.Unlock(); err == nil {
		t.Fatal("unlocked with a directory as the Auto-Type file")
	}
	must(t, os.Remove(path))
	must(t, x.b.Unlock())
	must(t, os.Mkdir(path, 0o700)) // nor written
	if err := x.b.SetAutoTypeEnabled(true); err == nil {
		t.Fatal("stored over a directory")
	}
	must(t, os.Remove(path))
	// More than 4096 sequences are not written (they could not be read back).
	x.app.mu.Lock()
	var e *entry
	for _, v := range x.app.s.entries {
		e = v
	}
	seqs := map[key]string{}
	for i := range autoTypeMaxEntries + 1 {
		k := key{vault: logs.ID{byte(i >> 8)}, item: logs.ID{byte(i)}}
		x.app.s.entries[k] = e
		seqs[k] = "{PASSWORD}"
	}
	err = x.app.s.saveAutoType(autoTypeState{seqs: seqs})
	x.app.mu.Unlock()
	wantCode(t, err, CodeInvalid)
}
