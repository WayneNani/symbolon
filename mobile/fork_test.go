package mobile

import (
	"bytes"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/vaultapp"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// changes publishes a change of the account by the laptop.
func (o *device) changes(name string) {
	o.w.t.Helper()
	_, err := o.eng.SyncAccount(o.w.ctx)
	must(o.w.t, err)
	out, err := o.d.AddCredential([]byte("0123456789abcdef"), name)
	must(o.w.t, err)
	must(o.w.t, o.eng.Publish(o.w.ctx, out))
}

// twin is a copy of the laptop as a backup of the server knows it.
func (w *world) twin(srv *memserver.Server) *device {
	w.t.Helper()
	acct := w.laptop.d.Log().Account()
	raw, err := srv.Session(acct).GetLog(w.ctx, logs.LogID{Kind: logs.KindAccount, ID: acct}, 0)
	must(w.t, err)
	es, err := logs.DecodeEntries(raw)
	must(w.t, err)
	l, err := logs.ReplayAccount(acct, es)
	must(w.t, err)
	d, err := account.Restore(l, w.laptop.d.Saved(), account.Options{Platform: bytes.Repeat([]byte{7}, 32),
		Storage: logs.StorageSoftware, Name: "laptop", Now: w.now})
	must(w.t, err)
	eng, err := sync.Open(sync.Config{Transport: srv.Session(acct), Store: sync.NewMemStore(), StateKey: bytes.Repeat([]byte{0x17}, 32),
		Account: d, Holder: d.Authority(), Server: origin, Joined: sync.JoinedGenesis, Status: sync.StatusConfirmed, Now: w.now})
	must(w.t, err)
	_, err = eng.LoadKeyring(w.ctx, d)
	must(w.t, err)
	must(w.t, eng.LoadIdentity(w.ctx, d))
	return &device{w: w, d: d, eng: eng}
}

// reopen unlocks the phone at another state of the server.
func (p *phone) reopen(srv *memserver.Server) {
	p.w.srv = srv
	p.app.Lock()
	must(p.w.t, p.app.Unlock())
}

// TestServerFaults (spec/03 FR-4, spec/28 W-B): the phone uploads what the server lost, and cleans up another version of the
// account. What each step checks is tested in internal/vaultapp.
func TestServerFaults(t *testing.T) {
	w := newWorld(t)
	w.laptop.put(&items.Plain{Type: items.TypeNote, Title: "a"})
	p := w.phone()
	p.pair()
	old := w.srv.Clone()
	w.laptop.changes("one")
	_, err := p.app.SyncNow()
	must(t, err)
	p.reopen(old.Clone())
	if p.alert("server-behind") == nil {
		t.Fatal("no alert about an old state")
	}
	p.net.appendErr = sync.ErrRateLimited
	r, err := read[vaultapp.ReuploadResult](p.app.Reupload())
	must(t, err)
	if r.Uploaded != 0 || len(r.Failed) != 1 || r.Failed[0].Name != "" || r.Failed[0].Code != string(vaultapp.CodeQuota) || r.Problem == nil {
		t.Fatalf("a server that takes nothing: %+v", r)
	}
	p.net.appendErr = nil
	r, err = read[vaultapp.ReuploadResult](p.app.Reupload())
	must(t, err)
	if r.Uploaded != 1 || len(r.Failed) != 0 || r.Problem != nil {
		t.Fatalf("result %+v", r)
	}

	// Another version: the server has the same position from somebody else.
	twin := w.twin(old)
	twin.changes("two")
	p.reopen(old)
	if p.alert("account-fork") == nil {
		t.Fatal("no alert about a fork")
	}
	f, err := read[vaultapp.AccountForkView](p.app.AccountFork())
	must(t, err)
	if len(f.Own) != 1 || len(f.Served) != 1 || !strings.HasPrefix(f.Own[0].Signers, "laptop (") || f.Own[0].Type != "add-credential" ||
		f.Own[0].At == nil || f.Since == nil || f.Resolved || !f.Resolvable || len(f.Signers) != 1 {
		t.Fatalf("fork %+v", f)
	}
	wantCode(t, p.app.AcceptAccountFork(), vaultapp.CodeIntegrity)
	f, err = read[vaultapp.AccountForkView](p.app.AccountFork())
	must(t, err)
	must(t, p.app.ResolveAccountFork(w.laptop.codes[0], f.Signers[0].ID))
	if p.alert("account-fork") != nil {
		t.Fatal("still a fork")
	}

	p.app.Lock()
	for name, f := range map[string]func() error{
		"compare": func() error { _, err := p.app.AccountFork(); return err },
		"accept":  p.app.AcceptAccountFork,
		"resolve": func() error { return p.app.ResolveAccountFork(w.laptop.codes[0], "") },
		"upload":  func() error { _, err := p.app.Reupload(); return err },
		"vault":   func() error { _, err := p.app.LogFork("x"); return err },
	} {
		if err := f(); err == nil || err.Error() != string(vaultapp.CodeLocked) {
			t.Errorf("%s while locked: %v", name, err)
		}
	}
}

// TestVaultFork (spec/03 FR-6 to FR-8): the phone compares both versions of a vault and keeps the server's.
func TestVaultFork(t *testing.T) {
	w := newWorld(t)
	o, _ := w.stranger()
	w.join(o)
	bob, l := o.d.Log().Account(), w.laptop
	v, err := l.eng.CreateVault(w.ctx, l.d, logs.VaultShared, nil)
	must(t, err)
	l.putIn(v, &items.Plain{Type: items.TypeNote, Title: "a"})
	l.put(&items.Plain{Type: items.TypeNote, Title: "b"})
	p := w.phone()
	p.pair()
	must(t, p.app.ShareVault(v.String(), bob.String(), "read", ""))
	old := w.srv.Clone()
	_, err = p.app.UnshareVault(v.String(), bob.String())
	must(t, err)
	twin := w.twin(old)
	_, err = twin.eng.LoadVaultKeys(w.ctx, twin.d, v)
	must(t, err)
	must(t, twin.eng.RotateVault(w.ctx, twin.d, v))
	p.reopen(old)
	a := p.alert("log-fork")
	if a == nil {
		t.Fatal("no alert")
	}
	f, err := read[vaultapp.LogForkView](p.app.LogFork(a.ID))
	must(t, err)
	if f.Kind != "vault" || len(f.Own) == 0 || f.Own[0].Type != "revoke" || f.Served.Type != "rotate" || len(f.Lost) != 1 ||
		f.Carried[0].Kind != "role" || len(f.Forged) != 0 || len(f.Readmitted) != 0 || len(f.Suspect) != 0 || !f.Resolvable {
		t.Fatalf("fork %+v", f)
	}
	wantCode(t, p.app.AcceptLogFork(a.ID), vaultapp.CodeIntegrity)
	_, err = p.app.LogFork(a.ID)
	must(t, err)
	q, err := read[vaultapp.ApprovalResult](p.app.ResolveLogFork(a.ID))
	must(t, err)
	if !q.Appended || p.alert("log-fork") != nil {
		t.Fatalf("resolution %+v", q)
	}
}
