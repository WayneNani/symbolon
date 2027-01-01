package e2e_test

import (
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	stdsync "sync"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/keystore"
	"github.com/WayneNani/symbolon/internal/vaultapp"
)

// wire is an app's way to the server: it notes the requests and can take a round trip of some length.
type wire struct {
	next  http.RoundTripper
	delay time.Duration

	mu   stdsync.Mutex
	seen []string
}

func (w *wire) RoundTrip(r *http.Request) (*http.Response, error) {
	w.mu.Lock()
	w.seen = append(w.seen, r.URL.Path[strings.LastIndexByte(r.URL.Path, '/')+1:])
	w.mu.Unlock()
	time.Sleep(w.delay)
	return w.next.RoundTrip(r)
}

func (w *wire) take() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := w.seen
	w.seen = nil
	return out
}

// TestReadAhead (04 SY-11, SY-12): a sync that finds nothing new is one Read, however many vaults there are, and a new entry
// is one Write.
func TestReadAhead(t *testing.T) {
	w := newWorld(t)
	net := &wire{next: w.srv.Client().Transport}
	dir := t.TempDir()
	app := vaultapp.New(vaultapp.Config{Dir: dir, Store: keystore.File{Dir: filepath.Join(dir, "keys")},
		Net: vaultapp.NewClientConnector(net), Clipboard: &uiClipboard{}, Platform: "linux"})
	t.Cleanup(app.Shutdown)
	b := vaultapp.NewBindings(app)
	sheet, err := b.StartAccount(vaultapp.AccountRequest{Server: w.url, Handle: "alice", DeviceName: "laptop", Invite: w.invite()})
	ok(t, err)
	_, err = b.ConfirmAccount(sheet.Codes[0])
	ok(t, err)
	var v string
	for n := range 3 {
		v, err = b.CreateVault(fmt.Sprintf("vault-%d", n), "secrets", "")
		ok(t, err)
		_, err = b.CreateItem(v, vaultapp.ItemDraft{Type: "note", Title: "Notiz"})
		ok(t, err)
	}
	_, err = b.SyncNow()
	ok(t, err)
	net.take()
	_, err = b.CreateItem(v, vaultapp.ItemDraft{Type: "note", Title: "Notiz"})
	ok(t, err)
	if got := net.take(); !slices.Equal(got, []string{"Write"}) {
		t.Fatalf("saving an entry asked for %v", got)
	}
	_, err = b.SyncNow()
	ok(t, err)
	if got := net.take(); !slices.Equal(got, []string{"Read"}) {
		t.Fatalf("a sync asked for %v", got)
	}
	ok(t, b.Lock())
	ok(t, b.Unlock())
	for {
		st, err := b.GetSyncStatus()
		ok(t, err)
		if st.State == "ok" {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if got := net.take(); !slices.Equal(got, []string{"BeginAuthoritySignIn", "FinishAuthoritySignIn", "GetAccountLog", "Read"}) {
		t.Fatalf("an unlock asked for %v", got)
	}
}

// pairWith returns a second device of x's account (05 §3) that compares its logs with the transparency tree.
func (x *dev) pairWith(name string) *dev {
	t, ctx, acct := x.w.t, x.w.ctx, x.d.Log().Account()
	t.Helper()
	nd, err := account.StartPairing(acct, opts(name))
	ok(t, err)
	ok(t, x.e.OpenPairingWindow(ctx))
	anon := x.w.cl.Anonymous()
	poll, err := sync.StartPairing(ctx, anon, nd, acct)
	ok(t, err)
	ok(t, x.e.ApprovePairing(ctx, x.d, nd.Code(), func(*account.PairingRequest) bool { return true }))
	resp, err := sync.TakePairing(ctx, anon, nd, poll)
	ok(t, err)
	s, err := x.w.cl.SignIn(ctx, acct, nd.Authority(), nd.Signer())
	ok(t, err)
	d, _, err := sync.FinishPairingAs(ctx, s, nd, acct, resp)
	ok(t, err)
	e, err := sync.Open(sync.Config{Transport: s, Ahead: s, Store: sync.NewMemStore(), StateKey: make([]byte, 32), Account: d,
		Holder: d.Authority(), Server: x.w.url, Joined: sync.JoinedPairing, Status: sync.StatusConfirmed, Transparency: s,
		Now: func() uint64 { return uint64(time.Now().Unix()) }})
	ok(t, err)
	return &dev{w: x.w, d: d, s: s, e: e, vault: x.vault}
}

// TestReadAheadRace (04 SY-11): while a device syncs on held answers, another one of the account writes. What the tree and
// the gossip then report is newer than the held logs, which is no rollback.
func TestReadAheadRace(t *testing.T) {
	w := newWorld(t)
	a := w.newAccount("alice")
	b := a.pairWith("phone")
	ok(t, b.e.LoadIdentity(w.ctx, b.d))
	_, err := b.e.LoadKeyring(w.ctx, b.d)
	ok(t, err)
	item := logs.NewID()
	a.write(item, "before")
	write := func(title string) {
		_, out, err := a.d.AddRecoveryCodes()
		ok(t, err)
		ok(t, a.e.Publish(w.ctx, out))
		a.write(item, title)
		_, err = a.e.PublishGossip(w.ctx, a.d.AK(), a.d.AKEpoch())
		ok(t, err)
	}
	for n, report := range []func() error{
		func() error { _, err := b.e.SyncTransparency(w.ctx); return err },
		func() error { return b.e.CheckGossip(w.ctx, b.d.AK(), b.d.AKEpoch()) },
	} {
		end, err := b.e.Ahead(w.ctx)
		ok(t, err)
		_, err = b.e.SyncAccount(w.ctx)
		ok(t, err)
		title := fmt.Sprintf("meanwhile %d", n)
		write(title)
		ok(t, report())
		end()
		end, err = b.e.Ahead(w.ctx)
		ok(t, err)
		if got := b.read(item); got != title {
			t.Fatalf("the phone reads %q, want %q", got, title)
		}
		end()
	}
}
