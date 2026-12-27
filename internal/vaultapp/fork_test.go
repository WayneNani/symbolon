package vaultapp

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// restore puts a backup of the server in the place of the server, for the app after its next unlock and for others now.
func (w *world) restore(backup *memserver.Server, others ...*other) {
	w.t.Helper()
	w.srv = backup
	for _, o := range others {
		o.connect()
		_, err := o.eng.LoadKeyring(w.ctx, o.d)
		must(w.t, err)
	}
}

// reopen locks and unlocks the app.
func (x *desk) reopen() {
	x.w.t.Helper()
	x.app.Lock()
	must(x.w.t, x.b.Unlock())
}

// served is the account log as the server has it now.
func (w *world) served() *logs.AccountLog {
	w.t.Helper()
	acct := w.phone.acct()
	raw, err := w.srv.Session(acct).GetLog(w.ctx, logs.LogID{Kind: logs.KindAccount, ID: acct}, 0)
	must(w.t, err)
	es, err := logs.DecodeEntries(raw)
	must(w.t, err)
	l, err := logs.ReplayAccount(acct, es)
	must(w.t, err)
	return l
}

// twin is a second copy of the phone at the served log, as from a backup of the phone.
func (w *world) twin() *other {
	w.t.Helper()
	d, err := account.Restore(w.served(), w.phone.d.Saved(), account.Options{Platform: bytes.Repeat([]byte{7}, 32),
		Storage: logs.StorageSoftware, Name: "phone", Now: w.now})
	must(w.t, err)
	o := &other{w: w, d: d, codes: w.phone.codes}
	o.open()
	_, err = o.eng.LoadKeyring(w.ctx, d)
	must(w.t, err)
	return o
}

func (o *other) addsCodes() {
	o.w.t.Helper()
	_, out, err := o.d.AddRecoveryCodes()
	must(o.w.t, err)
	must(o.w.t, o.eng.Publish(o.w.ctx, out))
}

// forkedAccount is an app whose server shows another version of the account: the phone added recovery codes in both.
func forkedAccount(t *testing.T) (*world, *desk, *other) {
	w, x := paired(t)
	_, err := w.phone.eng.SyncAccount(w.ctx)
	must(t, err)
	twin, backup := w.twin(), w.srv.Clone()
	w.phone.addsCodes()
	must(t, second(x.b.SyncNow()))
	w.restore(backup, twin)
	twin.addsCodes()
	x.reopen()
	return w, x, twin
}

// TestResolveAccountFork (03 FR-4, 05 §5): the app stays on its version read-only, compares both and cleans up the server's
// with a recovery code; only what it showed is signed.
func TestResolveAccountFork(t *testing.T) {
	w, x, twin := forkedAccount(t)
	if a := alertsOf(t, x, alertAccountFork); len(a) != 1 || a[0].Severity != severityAlarm || !status(t, x).LocalCopy {
		t.Fatalf("alerts %+v", a)
	}
	wantCode(t, x.b.ResolveAccountFork(w.phone.codes[0], nil), CodeNotFound) // nothing shown
	wantCode(t, x.b.AcceptAccountFork(), CodeNotFound)
	f, err := x.b.GetAccountFork()
	must(t, err)
	if len(f.Own) != 8 || len(f.Served) != 8 || f.Own[0].Signers != f.Signers[0].Name || f.Own[0].Type != logs.TypeAddAuthority ||
		f.Own[0].At == nil || f.Since == nil || f.Resolved || !f.Resolvable || len(f.Signers) != 1 ||
		f.Signers[0].Name != "phone ("+f.Signers[0].ID[:8]+")" || f.Signers[0].Kind != "device" {
		t.Fatalf("fork %+v", f)
	}
	phone := f.Signers[0].ID
	wantCode(t, x.b.ResolveAccountFork("wrong", []string{phone}), CodeInvalid)
	wantCode(t, x.b.ResolveAccountFork(w.phone.codes[0], []string{logs.NewID().String()}), CodeInvalid)
	wantCode(t, x.b.AcceptAccountFork(), CodeIntegrity) // nobody resolved it
	twin.addsCodes()
	wantCode(t, x.b.ResolveAccountFork(w.phone.codes[0], []string{phone}), CodeChanged)
	f, err = x.b.GetAccountFork()
	must(t, err)
	if len(f.Served) != 16 {
		t.Fatalf("the server's version %+v", f.Served)
	}
	// The connection breaks right after the resolution: it counts, and the next sync goes on.
	w.net.onRevoke = func() { w.net.down = client.ErrUnavailable }
	must(t, x.b.ResolveAccountFork(w.phone.codes[0], []string{phone}))
	if a := alertsOf(t, x, alertAccountFork); len(a) != 0 || !status(t, x).LocalCopy || !x.app.s.reanchor {
		t.Fatalf("after the resolution %+v %+v", a, status(t, x))
	}
	w.net.onRevoke, w.net.down = nil, nil
	must(t, second(x.b.SyncNow()))
	if st := status(t, x); st.LocalCopy || st.Problem != nil || x.app.s.reanchor {
		t.Fatalf("after the sync %+v", st)
	}
	id, _ := parseID(phone)
	if a, _ := w.served().Authority(id); !a.Removed {
		t.Fatal("the phone still belongs to the account")
	}
	must(t, second(x.b.CreateItem(x.personalID(), ItemDraft{Type: items.TypeNote, Title: "nachher"})))
	_, err = x.b.GetAccountFork()
	wantCode(t, err, CodeNotFound)
	x.reopen()
	if got := titlesOf(t, x); !slices.Equal(got, []string{"Mail", "nachher"}) {
		t.Fatalf("items %v", got)
	}
}

// TestAcceptAccountFork (03 FR-5): another device resolved the fork; the app follows only the version it showed.
func TestAcceptAccountFork(t *testing.T) {
	w, x, twin := forkedAccount(t)
	r, err := twin.eng.PrepareResolution(w.ctx, twin.d, w.phone.d.Log().Entries())
	must(t, err)
	out, err := twin.d.ResolveFork(r.Params(w.phone.codes[0], nil))
	must(t, err)
	must(t, twin.eng.PublishResolution(w.ctx, r, out))
	f, err := x.b.GetAccountFork()
	must(t, err)
	if !f.Resolved || f.Resolvable || len(f.Signers) != 0 {
		t.Fatalf("fork %+v", f)
	}
	twin.addsCodes()
	wantCode(t, x.b.AcceptAccountFork(), CodeChanged)
	must(t, second(x.b.GetAccountFork()))
	must(t, x.b.AcceptAccountFork())
	if st := status(t, x); st.LocalCopy || len(alertsOf(t, x, alertAccountFork)) != 0 {
		t.Fatalf("status %+v", st)
	}
	if got := titlesOf(t, x); !slices.Equal(got, []string{"Mail"}) {
		t.Fatalf("items %v", got)
	}
}

// TestForkGone: the server shows only the common part instead of its other version. That is no fork any more, but not in order
// either: the notifications say so at once, and still do when the server falls silent (17 SA-19: nor does the SSH agent sign).
func TestForkGone(t *testing.T) {
	w, x := paired(t)
	id, _ := x.sshKeyItem("deploy")
	must(t, x.b.SetSshKey(id, SSHKeySettings{Load: loadAlways}))
	must(t, second(x.b.SyncNow()))
	must(t, second(w.phone.eng.SyncAccount(w.ctx)))
	twin, backup, common := w.twin(), w.srv.Clone(), w.srv.Clone()
	w.phone.addsCodes()
	must(t, second(x.b.SyncNow()))
	w.restore(backup, twin)
	twin.addsCodes()
	x.reopen()
	w.srv = common
	wantCode(t, second(x.b.GetAccountFork()), CodeNotFound)
	if len(alertsOf(t, x, alertAccountFork)) != 0 || len(alertsOf(t, x, alertServerBehind)) != 1 {
		t.Fatalf("alerts %+v", x.app.s.faultAlerts())
	}
	for _, w.net.down = range []error{nil, client.ErrUnavailable} {
		must(t, second(x.b.SyncNow()))
		if len(alertsOf(t, x, alertAccountFork)) != 0 || len(alertsOf(t, x, alertServerBehind)) != 1 ||
			*status(t, x).Problem != string(CodeIntegrity) || x.app.agent.loaded != 0 || x.app.agent.problem != agentIntegrity {
			t.Fatalf("server down %v: %+v, %d keys", w.net.down, status(t, x), x.app.agent.loaded)
		}
	}
}

// TestForkListsAll (03 FR-4): the comparison lists every change, also one that is no news otherwise (AL-11).
func TestForkListsAll(t *testing.T) {
	w, x := paired(t)
	must(t, second(w.phone.eng.SyncAccount(w.ctx)))
	id := []byte("0123456789abcdef")
	out, err := w.phone.d.AddCredential(id, "k")
	must(t, err)
	must(t, w.phone.eng.Publish(w.ctx, out))
	kek, err := account.DeviceKEK(bytes.Repeat([]byte{7}, 32), w.phone.d.Authority())
	must(t, err)
	keys, err := devicelayer.AuthorityKeys(kek, w.phone.d.Saved())
	must(t, err)
	es := w.served().Entries()
	last := es[len(es)-1]
	prev := last.Hash()
	en, err := logs.NewEntry(logs.Draft{Log: last.Log, Seq: last.Seq + 1, Prev: &prev, Time: last.Time,
		Type: logs.TypeRemoveCredential, Body: logs.RemoveCredentialBody{CredentialID: id}})
	must(t, err)
	l, err := logs.ReplayAccount(w.phone.acct(), append(es, en.Sign(keys)))
	must(t, err)
	got := x.app.s.forkChanges(l, en.Seq-1)
	if len(got) != 2 || got[1].Type != logs.TypeRemoveCredential || !strings.HasPrefix(got[1].Signers, "phone (") {
		t.Fatalf("changes %+v", got)
	}
}

// TestShortFork (03 FR-2): a server whose other version is shorter than the device's shows a fork, too, not an old state.
func TestShortFork(t *testing.T) {
	w, x := paired(t)
	backup := w.srv.Clone()
	must(t, second(w.phone.eng.SyncAccount(w.ctx)))
	twin := w.twin()
	w.phone.addsCodes()
	must(t, second(x.b.SyncNow()))
	w.restore(backup, twin)
	out, err := twin.d.AddCredential([]byte("0123456789abcdef"), "k")
	must(t, err)
	must(t, twin.eng.Publish(w.ctx, out))
	x.reopen()
	if len(alertsOf(t, x, alertAccountFork)) != 1 || len(alertsOf(t, x, alertServerBehind)) != 0 {
		t.Fatal("not a fork")
	}
}

// TestForkWithoutCopy (07 CS-13): a state that does not hold the device's own version cannot compare.
func TestForkWithoutCopy(t *testing.T) {
	w, x, _ := forkedAccount(t)
	compare := func(c Code) {
		t.Helper()
		for _, f := range []func() error{func() error { return second(x.b.GetAccountFork()) },
			func() error { return second(x.b.Reupload()) }} {
			wantCode(t, f(), c)
		}
	}
	w.net.down = client.ErrUnavailable
	compare(CodeUnavailable)
	w.net.down, w.net.signInErr = nil, client.ErrUnavailable
	compare(CodeUnavailable)
	w.net.signInErr = nil
	must(t, second(x.b.GetAccountFork()))
	st, sk := stateOf(t, x)
	st.AccountLog = nil
	b, err := sync.SealState(sk, st)
	must(t, err)
	must(t, os.WriteFile(x.syncFile(sync.StateFile), b, 0o600))
	compare(CodeNoCopy)
	must(t, second(x.b.SyncNow()))
	wantCode(t, x.b.AcceptAccountFork(), CodeNotFound) // the view is gone with the failure
}

// TestReupload (28 RU-1…RU-4): a server that shows an older backup leaves the app read-only on what it knows; the user has it
// upload what is missing there, and it syncs again.
func TestReupload(t *testing.T) {
	w, x := paired(t)
	_, err := w.phone.eng.SyncAccount(w.ctx)
	must(t, err)
	res, err := x.b.Reupload()
	must(t, err)
	if res.Uploaded != 0 || len(res.Failed) != 0 || res.Problem != nil {
		t.Fatalf("nothing is missing: %+v", res)
	}
	backup := w.srv.Clone()
	w.phone.addsCodes()
	must(t, second(x.b.SyncNow()))
	w.srv = backup
	x.reopen()
	if a := alertsOf(t, x, alertServerBehind); len(a) != 1 || a[0].Severity != severityAlarm || !status(t, x).LocalCopy {
		t.Fatalf("alerts %+v %+v", a, status(t, x))
	}
	if got := titlesOf(t, x); !slices.Equal(got, []string{"Mail"}) {
		t.Fatalf("items %v", got)
	}
	_, err = x.b.GetAccountFork()
	wantCode(t, err, CodeNotFound)
	res, err = x.b.Reupload()
	must(t, err)
	if res.Uploaded != 8 || len(res.Failed) != 0 || res.Problem != nil {
		t.Fatalf("result %+v", res)
	}
	if st := status(t, x); st.LocalCopy || len(alertsOf(t, x, alertServerBehind)) != 0 {
		t.Fatalf("status %+v", st)
	}
}

// TestReuploadLimits (28 RU-6): what the server lost of the items stays lost; the app shows them from its own copy and says so.
func TestReuploadLimits(t *testing.T) {
	w, x := paired(t)
	backup := w.srv.Clone()
	must(t, second(x.b.CreateItem(x.personalID(), ItemDraft{Type: items.TypeNote, Title: "neu"})))
	w.srv = backup
	x.reopen()
	own := func() {
		t.Helper()
		if a := alertsOf(t, x, alertServerBehind); len(a) != 1 || !status(t, x).LocalCopy {
			t.Fatalf("alerts %+v %+v", a, status(t, x))
		}
		if got := titlesOf(t, x); !slices.Equal(got, []string{"Mail", "neu"}) {
			t.Fatalf("items %v", got)
		}
	}
	own()
	res, err := x.b.Reupload()
	must(t, err)
	if res.Uploaded != 0 || len(res.Failed) != 0 || res.Problem == nil || *res.Problem != string(CodeIntegrity) {
		t.Fatalf("result %+v", res)
	}
	own()
	// Another device goes on from the backup.
	pv, _ := parseID(x.personalID())
	w.restore(backup, w.phone)
	w.phone.put(pv, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "anders"})
	x.reopen()
	own()

	// Without a copy, or with one that cannot be read, the app stays open, empty and with the alert.
	for _, unreadable := range []bool{false, true} {
		x.app.Lock()
		must(t, os.Remove(x.syncFile(devicelayer.FileOffline)))
		if unreadable {
			must(t, os.Mkdir(x.syncFile(devicelayer.FileOffline), 0o700))
		}
		must(t, x.b.Unlock())
		if a := alertsOf(t, x, alertServerBehind); len(a) != 1 || status(t, x).LocalCopy || *status(t, x).Problem != string(CodeWithheld) {
			t.Fatalf("alerts %+v %+v", a, status(t, x))
		}
	}
}

// TestReuploadVault: a vault that lacks something at the server stays readable, and the upload does not claim that all is well.
func TestReuploadVault(t *testing.T) {
	w, x, v := secretsWorld(t)
	backup := w.srv.Clone()
	must(t, second(x.b.CreateItem(v.String(), ItemDraft{Type: items.TypeNote, Title: "neu"})))
	w.srv = backup
	x.reopen()
	res, err := x.b.Reupload()
	must(t, err)
	if res.Problem == nil || *res.Problem != string(CodeIntegrity) || len(alertsOf(t, x, alertServerBehind)) != 1 {
		t.Fatalf("result %+v", res)
	}
	if got := titlesOf(t, x); !slices.Equal(got, []string{"db", "neu"}) {
		t.Fatalf("items %v", got)
	}
	wantCode(t, second(x.b.CreateItem(v.String(), ItemDraft{Type: items.TypeNote, Title: "mehr"})), CodeWriteLost)
}

// TestRollbackWhileOpen: a server that goes back under an open app raises the notification with the next sync, which stays while
// the server is silent; another version of the account on that server is a fork.
func TestRollbackWhileOpen(t *testing.T) {
	w, x := paired(t)
	must(t, second(w.phone.eng.SyncAccount(w.ctx)))
	twin, backup := w.twin(), w.srv.Clone()
	w.phone.addsCodes()
	must(t, second(x.b.SyncNow()))
	w.net.down = client.ErrUnavailable
	must(t, second(x.b.SyncNow()))
	if len(alertsOf(t, x, alertServerBehind)) != 0 {
		t.Fatal("a server that does not answer lost nothing")
	}
	w.net.down = nil
	w.srv = backup
	x.app.s.conn.(*memConn).Session = backup.DeviceSession(x.app.s.d.Log().Account(), x.app.s.d.Authority())
	for _, w.net.down = range []error{nil, client.ErrUnavailable} {
		must(t, second(x.b.SyncNow()))
		if len(alertsOf(t, x, alertServerBehind)) != 1 || len(alertsOf(t, x, alertAccountFork)) != 0 {
			t.Fatalf("server down %v: status %+v", w.net.down, status(t, x))
		}
	}
	w.net.down = nil
	w.restore(backup, twin)
	twin.addsCodes()
	must(t, second(x.b.SyncNow()))
	if len(alertsOf(t, x, alertAccountFork)) != 1 {
		t.Fatalf("status %+v", status(t, x))
	}
}

// TestReuploadUnsaved (05 RV-5): a removal that the server lost is uploaded only once this device noted that it has to be carried
// out there again.
func TestReuploadUnsaved(t *testing.T) {
	w, x := paired(t)
	backup := w.srv.Clone()
	must(t, x.b.RemoveDevice(w.phone.d.Authority().String()))
	w.srv = backup
	x.reopen()
	dir := filepath.Dir(x.syncFile(sync.StateFile))
	n := w.served().Len()
	must(t, os.Chmod(dir, 0o500))
	_, err := x.b.Reupload()
	must(t, os.Chmod(dir, 0o700))
	if err == nil || w.served().Len() != n {
		t.Fatalf("%v, %d entries, had %d", err, w.served().Len(), n)
	}
	if r, err := x.b.Reupload(); err != nil || r.Uploaded == 0 {
		t.Fatalf("%+v %v", r, err)
	}
}

// TestFaultAlerts: the reason why the app shows its own copy decides which notification explains it.
func TestFaultAlerts(t *testing.T) {
	_, x := paired(t)
	s := x.app.s
	for _, c := range []struct {
		local  error
		behind bool
		want   []string
	}{
		{nil, false, nil},
		{client.ErrUnavailable, false, nil},
		{sync.ErrFork, false, []string{alertAccountFork}},
		{sync.ErrRollback, false, []string{alertServerBehind}},
		{sync.ErrMissing, false, []string{alertServerBehind}},
		{personalFault{sync.ErrFork}, false, []string{alertServerBehind}}, // the personal vault's, not the account's
		{nil, true, []string{alertServerBehind}},
		{sync.ErrFork, true, []string{alertAccountFork, alertServerBehind}},
	} {
		s.local, s.alerts.behind = c.local, c.behind
		var got []string
		for _, a := range s.faultAlerts() {
			got = append(got, a.Kind)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%v, behind %v: %q", c.local, c.behind, got)
		}
	}
	s.local, s.alerts.behind = nil, false
}

// TestAccountForkFailures: a failure on the way decides nothing: the version shown last counts until the next comparison, and
// the fork can still be settled.
func TestAccountForkFailures(t *testing.T) {
	w, x, twin := forkedAccount(t)
	f, err := x.b.GetAccountFork()
	must(t, err)
	if f.Own[0].Kind != string(logs.AuthorityRecovery) || !strings.HasSuffix(f.Own[0].Subject, ")") {
		t.Fatalf("a change without its subject: %+v", f.Own[0])
	}
	if common, _ := w.served().Entry(f.Own[0].Seq - 1); deref(f.Since) != *unixISO(common.Time) {
		t.Fatalf("parted at %s", deref(f.Since))
	}
	code, phone := w.phone.codes[0], []string{f.Signers[0].ID}
	w.net.down = client.ErrUnavailable
	wantCode(t, x.b.AcceptAccountFork(), CodeUnavailable)
	wantCode(t, x.b.ResolveAccountFork(code, phone), CodeUnavailable)
	w.net.down = nil
	w.net.signInErr = client.ErrUnauthenticated
	wantCode(t, x.b.ResolveAccountFork(code, phone), CodeUnlockFailed)
	w.net.signInErr = nil
	w.net.appends, w.net.appendFailAt = 0, 1
	if err := x.b.ResolveAccountFork(code, phone); err == nil || len(alertsOf(t, x, alertAccountFork)) != 1 {
		t.Fatalf("the server refused it: %v", err)
	}
	w.net.appendFailAt = 0
	twin.addsCodes()
	w.net.failAt = w.net.calls + 1
	if _, err := x.b.GetAccountFork(); err == nil {
		t.Fatal("no answer of the server")
	}
	w.net.failAt = 0
	wantCode(t, x.b.ResolveAccountFork(code, phone), CodeNotFound) // the last comparison showed nothing
	unconfirm(t, x)
	must(t, x.app.s.save())
	if f, err = x.b.GetAccountFork(); err != nil || f.Resolvable || len(f.Signers) != 0 {
		t.Fatalf("a device that only reads: %+v %v", f, err)
	}
	if err := x.b.ResolveAccountFork(code, nil); err == nil {
		t.Fatal("resolved by a device that only reads")
	}
	sweep(t, "compare", func(t *testing.T) (*world, *desk) {
		w, x, _ := forkedAccount(t)
		return w, x
	}, func(_ *world, x *desk) error {
		f, err := x.b.GetAccountFork()
		if err == nil && (len(f.Own) == 0 || !f.Resolvable) {
			t.Errorf("a failure is not said: %+v", f)
		}
		return err
	})
}

// TestResolveAccountForkLate (05 §5, §6 step 5): the removed device writes an item while the user resolves the fork. It waits for the
// user's anchor; the app opens all the same, on the server's version, and stays on it.
func TestResolveAccountForkLate(t *testing.T) {
	w, x, twin := forkedAccount(t)
	f, err := x.b.GetAccountFork()
	must(t, err)
	must(t, twin.eng.LoadIdentity(w.ctx, twin.d))
	pv, _ := parseID(x.personalID())
	w.net.onAppend = func() {
		twin.put(pv, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "spät"})
	}
	must(t, x.b.ResolveAccountFork(w.phone.codes[0], []string{f.Signers[0].ID}))
	if w.net.onAppend != nil || len(alertsOf(t, x, alertAccountFork)) != 0 || status(t, x).LocalCopy {
		t.Fatalf("status %+v %s", status(t, x), deref(status(t, x).Problem))
	}
	if got := titlesOf(t, x); slices.Contains(got, "spät") {
		t.Fatalf("the removed device's item counts: %v", got)
	}
}

// TestResolveAccountForkBrokenOff (05 §18): the resolution reached the server, the change of the keys after it did not. The next
// sync completes it on the server's version.
func TestResolveAccountForkBrokenOff(t *testing.T) {
	w, x, _ := forkedAccount(t)
	f, err := x.b.GetAccountFork()
	must(t, err)
	w.net.appends, w.net.appendFailAt = 0, 4
	if err := x.b.ResolveAccountFork(w.phone.codes[0], []string{f.Signers[0].ID}); err == nil || !status(t, x).LocalCopy {
		t.Fatalf("nothing broke off: %v, status %+v", err, status(t, x))
	}
	w.net.appendFailAt = 0
	must(t, second(x.b.SyncNow()))
	if len(alertsOf(t, x, alertAccountFork)) != 0 || status(t, x).LocalCopy || status(t, x).Problem != nil || x.app.s.reanchor {
		t.Fatalf("status %+v, re-anchoring pending %v", status(t, x), x.app.s.reanchor)
	}
}

// TestReuploadRefused: what the server does not take is named, and what it does take counts.
func TestReuploadRefused(t *testing.T) {
	w, x := paired(t)
	id, err := x.b.CreateVault("Haus", "shared", "")
	must(t, err)
	must(t, second(w.phone.eng.SyncAccount(w.ctx)))
	backup := w.srv.Clone()
	v, _ := parseID(id)
	w.phone.addsCodes()
	must(t, second(w.phone.eng.LoadVaultKeys(w.ctx, w.phone.d, v)))
	must(t, second(w.phone.eng.SyncVault(w.ctx, v)))
	w.phone.appends(v, logs.TypeAnchor, logs.AnchorBody{})
	must(t, second(x.b.SyncNow()))
	w.srv = backup
	x.reopen()
	w.net.appends, w.net.appendFailAt = 0, 9 // after the 8 changes of the account
	r, err := x.b.Reupload()
	must(t, err)
	w.net.appendFailAt = 0
	if r.Uploaded != 8 || len(r.Failed) != 1 || r.Failed[0].Kind != "vault" || r.Failed[0].Name != "Haus" || r.Failed[0].Code == "" || r.Problem == nil {
		t.Fatalf("result %+v %v", r, deref(r.Problem))
	}
	r, err = x.b.Reupload()
	must(t, err)
	if r.Uploaded != 1 || len(r.Failed) != 0 || r.Problem != nil {
		t.Fatalf("result %+v %v", r, deref(r.Problem))
	}
	w.net.down = client.ErrUnavailable
	wantCode(t, second(x.b.Reupload()), CodeUnavailable)
}
