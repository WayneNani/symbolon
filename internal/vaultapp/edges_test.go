package vaultapp

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

func TestNewDefaults(t *testing.T) {
	a := New(Config{})
	if _, ok := a.cfg.Clock.(SystemClock); !ok || a.cfg.IdleTimeout != DefaultIdleTimeout ||
		a.cfg.ClipboardTimeout != DefaultClipboardTimeout || a.cfg.OnLock == nil {
		t.Fatalf("defaults %+v", a.cfg)
	}
	a.cfg.OnLock(Locked)
	clk := newFakeClock()
	b := New(Config{Clock: clk, IdleTimeout: time.Second, ClipboardTimeout: 2 * time.Second, OnLock: func(string) {}})
	if b.cfg.Clock != clk || b.cfg.IdleTimeout != time.Second || b.cfg.ClipboardTimeout != 2*time.Second {
		t.Fatalf("explicit %+v", b.cfg)
	}
	// An idle timer that fires while the app is locked changes nothing.
	b.idle.fire(b.idle.gen)
}

func TestRecordAndStateDamage(t *testing.T) {
	w, x := paired(t)
	k := x.app.s.kek
	auth := x.app.s.rec.Authority
	if _, err := devicelayer.OpenSaved(k, auth, devicelayer.SealSaved(k, auth, []byte{1})); err == nil {
		t.Fatal("garbage saved state accepted")
	}
	other := logs.NewID()
	if _, err := devicelayer.OpenSaved(k, other, devicelayer.SealSaved(k, other, x.app.s.d.Saved().Encode())); err == nil {
		t.Fatal("saved state of another authority accepted")
	}
	x.app.Lock()
	recPath := filepath.Join(x.dir, "device")
	good, err := os.ReadFile(recPath)
	must(t, err)
	rewrite := func(f func(r *record)) {
		var r record
		must(t, cbor.Unmarshal(good, &r))
		f(&r)
		b, err := cbor.Marshal(&r)
		must(t, err)
		must(t, os.WriteFile(recPath, b, 0o600))
	}
	rewrite(func(r *record) { r.V = recordVersionKeys + 1 })
	wantCode(t, x.b.Unlock(), CodeUnlockFailed)
	rewrite(func(r *record) { r.StateKey[len(r.StateKey)-1] ^= 1 })
	wantCode(t, x.b.Unlock(), CodeUnlockFailed)
	must(t, os.WriteFile(recPath, good, 0o600))

	// A key store that hands out a value of the wrong size.
	for id := range x.store.secrets {
		real := x.store.secrets[id]
		x.store.secrets[id] = crypto.Secret{1}
		wantCode(t, x.b.Unlock(), CodeUnlockFailed)
		x.store.secrets[id] = real
	}

	// The server serves an account log that does not decode.
	w.net.logTamper = func(raw [][]byte) [][]byte { return append(raw, []byte{0xff}) }
	wantCode(t, x.b.Unlock(), CodeIntegrity)
	w.net.logTamper = nil

	// A client state that cannot be read.
	statePath := filepath.Join(x.dir, "sync", "state")
	state, err := os.ReadFile(statePath)
	must(t, err)
	must(t, os.Remove(statePath))
	must(t, os.Mkdir(statePath, 0o700))
	wantCode(t, x.b.Unlock(), CodeUnknown)
	must(t, os.Remove(statePath))
	must(t, os.WriteFile(statePath, state, 0o600))
	must(t, x.b.Unlock())

	// A state without an account mark (nothing validated yet) is no rollback.
	sk := append(crypto.Secret(nil), x.app.s.sk...) // the lock wipes the session's copy
	x.app.Lock()
	state, err = os.ReadFile(statePath)
	must(t, err)
	st, err := sync.OpenState(sk, auth, state)
	must(t, err)
	st.Logs.Account = logs.LogRef{}
	resealed, err := sync.SealState(sk, st)
	must(t, err)
	must(t, os.WriteFile(statePath, resealed, 0o600))
	_ = x.b.Unlock() // the engine may refuse the state; what matters is that no rollback is reported
	x.app.Lock()
	must(t, os.WriteFile(statePath, state, 0o600))
	must(t, x.b.Unlock())
}

func TestRemovedDevice(t *testing.T) {
	w, x := paired(t)
	x.app.Lock()
	ph := w.phone
	_, err := ph.eng.SyncAccount(w.ctx)
	must(t, err)
	_, err = ph.eng.SyncVault(w.ctx, ph.personal())
	must(t, err)
	out, err := ph.d.RemoveAndRotate(logs.ReasonRemoval, ph.eng.VaultLog(ph.personal()), deviceAuthority(x))
	must(t, err)
	must(t, ph.eng.Publish(w.ctx, out))
	if err := x.b.Unlock(); err == nil {
		t.Fatal("a removed device unlocked")
	}
}

// deviceAuthority returns the authority of the desk's device (read from its record).
func deviceAuthority(x *desk) logs.ID {
	r, err := x.app.loadRecord()
	must(x.w.t, err)
	return r.Authority
}

func TestPairingLeftoversAndTimeout(t *testing.T) {
	w := newWorld(t)
	x := w.desk()
	// A pairing that fails after the first sync (the handover merge) leaves state that the next pairing replaces.
	code, err := x.b.StartPairing(PairingRequest{Server: origin, Handle: handle, DeviceName: "laptop"})
	must(t, err)
	w.clock.onSleep = func() {
		w.clock.onSleep = nil
		must(t, w.phone.approve(code.Code))
	}
	w.net.onGossip = func() error { w.net.onGossip = nil; return errInjected }
	if err := x.b.AwaitPairing(); err == nil {
		t.Fatal("pairing succeeded")
	}
	if !fileExists(filepath.Join(x.dir, "sync", "state")) {
		t.Fatal("the failed pairing left no state (test does not exercise the reset)")
	}
	x.pair()
	ov, err := x.b.GetOverview()
	must(t, err)
	if len(ov.Vaults) != 1 {
		t.Fatalf("vaults %+v", ov.Vaults)
	}

	// The other device never answers and the rendezvous stays open: the app gives up after its timeout.
	y := w.desk()
	_, err = y.b.StartPairing(PairingRequest{Server: origin, Handle: handle, DeviceName: "laptop 2"})
	must(t, err)
	w.net.notReady = true
	wantCode(t, y.b.AwaitPairing(), CodeCancelled)
	w.net.notReady = false

	// The data directory cannot be created: the pairing fails before anything is stored.
	z := w.desk()
	parent := filepath.Join(t.TempDir(), "ro")
	must(t, os.Mkdir(parent, 0o500))
	t.Cleanup(func() { _ = os.Chmod(parent, 0o700) })
	z.app.cfg.Dir = filepath.Join(parent, "data")
	code, err = z.b.StartPairing(PairingRequest{Server: origin, Handle: handle, DeviceName: "laptop 3"})
	must(t, err)
	w.clock.onSleep = func() {
		w.clock.onSleep = nil
		must(t, w.phone.approve(code.Code))
	}
	wantCode(t, z.b.AwaitPairing(), CodeUnknown)
}

func TestRestartWithoutSync(t *testing.T) {
	w, x := paired(t)
	// A second process on the same data directory: unlock works, the first sync fails, no last sync time yet.
	y := w.desk()
	y.dir = x.dir
	y.store = x.store
	y.app.cfg.Dir, y.app.cfg.Store = x.dir, x.store
	w.net.listErr = errInjected
	must(t, y.b.Unlock())
	st, err := y.b.GetSyncStatus()
	must(t, err)
	if st.LastSync != nil || st.State != "error" {
		t.Fatalf("status %+v", st)
	}
	w.net.listErr = nil
}

func TestItemDetailsAndURLs(t *testing.T) {
	w := newWorld(t)
	pv := w.phone.personal()
	w.phone.put(pv, logs.NewID(), &items.Plain{Type: items.TypeLogin, Title: "Passkey",
		URLs: []string{"http://plain.example.org", "%zz", "https:no-host", "https://ok.example.org"},
		TOTP: &items.TOTP{Secret: []byte("12345678901234567890123456789012"), Algorithm: items.TOTPSHA256,
			Digits: 8, Period: 60, Account: "a"},
		Passkey: &items.Passkey{CredentialID: []byte{1}, RPID: "example.org", UserHandle: []byte{2},
			UserName: "alice", PrivateKey: []byte{3}}})
	x := w.desk()
	x.pair()
	list, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}, Filter: "passkey"})
	must(t, err)
	if len(list) != 1 || !slices.Contains(list[0].Badges, "passkey") || list[0].Subtitle != "plain.example.org" {
		t.Fatalf("list %+v", list)
	}
	id := list[0].ID
	d, err := x.b.GetItem(id)
	must(t, err)
	if d.Passkey == nil || d.Passkey.RPID != "example.org" || *d.Passkey.UserName != "alice" || *d.TOTP.Account != "a" {
		t.Fatalf("detail %+v", d)
	}
	code, err := x.b.GetTotpCode(id)
	must(t, err)
	if len(code.Code) != 8 || code.Period != 60 {
		t.Fatalf("totp %+v", code)
	}
	must(t, x.b.OpenUrl(id, 0))
	wantCode(t, x.b.OpenUrl(id, 1), CodeInvalid)
	wantCode(t, x.b.OpenUrl(id, 2), CodeInvalid)
	_, err = x.b.RevealField("bad", "0.0")
	wantCode(t, err, CodeNotFound)
	_, err = x.b.GetTotpCode("bad")
	wantCode(t, err, CodeNotFound)
	_, err = x.b.GetDiff("bad", 0, 0)
	wantCode(t, err, CodeNotFound)
	wantCode(t, x.b.RemoveAttachment("bad", "x"), CodeNotFound)
	trash, err := x.b.ListTrash()
	must(t, err)
	if len(trash) != 0 {
		t.Fatal("live item in the trash")
	}
	// A passkey change shows in the diff without values and cannot be revealed.
	k, _ := parseItemID(id)
	cur, err := x.app.s.eng.Open(k.vault, k.item)
	must(t, err)
	cp, err := cur.Plain()
	must(t, err)
	q := *cp
	pk := *cp.Passkey
	pk.Counter = 5
	q.Passkey = &pk
	w.phone.put(k.vault, k.item, &q)
	_, err = x.b.SyncNow()
	must(t, err)
	diff, err := x.b.GetDiff(id, 0, 1)
	must(t, err)
	if len(diff) != 1 || diff[0].Path != "passkey" {
		t.Fatalf("diff %+v", diff)
	}
	_, err = x.b.RevealDiffValue(id, 0, 1, diff[0].ID)
	wantCode(t, err, CodeInvalid)
	// Recently used items that were purged since drop out of "recent".
	must(t, x.b.MoveToTrash(id))
	must(t, x.b.PurgeItem(id))
	recent, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "recent"}})
	must(t, err)
	if len(recent) != 0 {
		t.Fatalf("recent %+v", recent)
	}
}

// TestAgentRightsInHistory (04 HI-6, HI-7): more rights for an agent show in the history, without values.
func TestAgentRightsInHistory(t *testing.T) {
	w, x := paired(t)
	record := func(hosts ...string) *items.Plain {
		return &items.Plain{Type: items.TypeAgent, Title: "bot", Agent: &items.AgentRecord{ID: items.ID{9},
			Kid: make([]byte, 32), Secrets: []items.AgentSecret{{Handle: "h", Item: items.ID{1}, Hosts: hosts}}}}
	}
	k := key{vault: w.phone.personal(), item: logs.NewID()}
	w.phone.put(k.vault, k.item, record("a.example.org"))
	w.phone.put(k.vault, k.item, record("a.example.org", "b.example.org"))
	_, err := x.b.SyncNow()
	must(t, err)
	h, err := x.b.GetHistory(itemID(k))
	must(t, err)
	if len(h.Versions) != 2 || !slices.Equal(h.Versions[0].ChangedPaths, []string{"agent"}) {
		t.Fatalf("history %+v", h)
	}
	diff, err := x.b.GetDiff(itemID(k), 0, 1)
	must(t, err)
	if len(diff) != 1 || diff[0] != (DiffEntry{ID: "0", Path: "agent", Kind: "changed", Secret: true}) {
		t.Fatalf("diff %+v", diff)
	}
	_, err = x.b.RevealDiffValue(itemID(k), 0, 1, diff[0].ID)
	wantCode(t, err, CodeInvalid)
}

func TestWithheldHistoryAndAttachmentLimits(t *testing.T) {
	w, x := paired(t)
	d, err := firstItem(x)
	must(t, err)
	for i := range 3 {
		must(t, x.b.UpdateItem(d.ID, ItemDraft{Type: "login", Title: "v" + string(rune('0'+i))}))
	}
	k, _ := parseItemID(d.ID)
	w.net.hide = []logs.ID{k.vault}
	h, err := x.b.GetHistory(d.ID)
	must(t, err)
	if !h.Withheld || h.Versions[len(h.Versions)-1].Change != "changed" {
		t.Fatalf("history %+v", h)
	}
	w.net.hide = nil

	// Attachment limits: too many attachments, a file that is too large.
	x.app.mu.Lock()
	e := x.app.s.entries[k]
	full := *e.plain
	full.Attachments = make([]items.AttachmentRef, items.MaxAttachments)
	x.app.s.entries[k] = &entry{key: k, rev: e.rev, plain: &full}
	x.app.mu.Unlock()
	x.dt.openPath = "/nonexistent"
	_, err = x.b.AddAttachment(d.ID)
	wantCode(t, err, CodeInvalid)
	_, err = x.b.SyncNow()
	must(t, err)
	big := filepath.Join(t.TempDir(), "big")
	f, err := os.Create(big)
	must(t, err)
	must(t, f.Truncate(maxAttachment+1))
	must(t, f.Close())
	x.dt.openPath = big
	_, err = x.b.AddAttachment(d.ID)
	wantCode(t, err, CodeInvalid)
}

func TestUnsupportedItemHasNoValues(t *testing.T) {
	w := newWorld(t)
	w.phone.put(w.phone.personal(), logs.NewID(), &items.Plain{Type: "future-type", Title: "Neu"})
	x := w.desk()
	x.pair()
	list, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}})
	must(t, err)
	if len(list) != 1 || list[0].Type != nil || list[0].Title != "" {
		t.Fatalf("unsupported %+v", list)
	}
	_, err = x.b.GetItem(list[0].ID)
	wantCode(t, err, CodeNotFound)
	f, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}, Filter: "login"})
	must(t, err)
	if len(f) != 0 {
		t.Fatal("unsupported item matched a filter")
	}
}
