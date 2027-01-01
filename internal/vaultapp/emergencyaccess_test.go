package vaultapp

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/keystore"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// known makes b a contact of the app whose safety number was compared, and connects both accounts.
func (x *desk) known(b *other) {
	x.w.t.Helper()
	v := logs.NewID()
	must(x.w.t, x.w.srv.Session(x.w.phone.acct()).CreateVault(x.w.ctx, v))
	x.w.srv.SetRole(v, b.acct(), memserver.RoleRead)
	s := x.app.s
	_, err := s.eng.Contact(x.w.ctx, b.acct())
	must(x.w.t, err)
	sn, err := s.eng.SafetyNumber(b.acct())
	must(x.w.t, err)
	must(x.w.t, x.b.VerifyContact(b.acct().String(), sn))
}

func (x *desk) emergency() EmergencyView {
	x.w.t.Helper()
	v, err := x.b.GetEmergency()
	must(x.w.t, err)
	return v
}

// TestEmergencySetup (12 EA-2, EA-5, EA-7, EA-21): the app sets emergency access up with compared contacts, finishes a setup
// that broke off, and ends it.
func TestEmergencySetup(t *testing.T) {
	w, x := paired(t)
	wantCode(t, x.b.RevokeEmergency(), CodeInvalid) // there is none
	bob, carol, dave := w.account("bob", "bob-laptop"), w.account("carol", "carol-laptop"), w.account("dave", "dave-laptop")
	x.known(bob)
	x.known(carol)
	two := []string{bob.acct().String(), carol.acct().String()}
	if v := x.emergency(); v.Setup != nil || v.Trusts == nil || v.Requests == nil || len(v.Trusts)+len(v.Requests) != 0 || v.Incomplete {
		t.Fatalf("nothing set up: %+v", v)
	}
	for name, c := range map[string]struct {
		who             []string
		threshold, days int
	}{"nobody": {nil, 1, 14}, "one trustee": {two[:1], 1, 14}, "alone": {two, 1, 14}, "too many": {two, 3, 14}, "short": {two, 2, 2}, "long": {two, 2, 91},
		"negative": {two, -1, -14}, "not compared": {[]string{two[0], dave.acct().String()}, 2, 14}, "no account": {append(two, "zz"), 2, 14}} {
		if err := x.b.SetupEmergency(c.who, c.threshold, c.days); err != CodeInvalid {
			t.Errorf("%s: %v", name, err)
		}
	}
	if x.emergency().Setup != nil {
		t.Fatal("a refused setup")
	}
	wantCode(t, x.b.FinishEmergency(), CodeNotFound)
	w.net.setupErr = client.ErrUnavailable
	wantCode(t, x.b.SetupEmergency(two, 2, 90), CodeUnavailable)
	w.net.setupErr = nil
	if s := x.emergency().Setup; s == nil || s.Ready {
		t.Fatalf("without the shares at the server: %+v", s)
	}
	file := filepath.Join(x.dir, dirSync, "emergency-setup")
	kept, err := os.ReadFile(file)
	must(t, err)
	must(t, os.WriteFile(file, []byte{1}, 0o600))
	if s := x.emergency().Setup; s == nil || s.Ready {
		t.Fatalf("with a damaged file of what is left to do: %+v", s)
	}
	must(t, os.WriteFile(file, kept, 0o600))
	must(t, x.b.FinishEmergency())
	s := x.emergency().Setup
	if s == nil || !s.Ready || s.Threshold != 2 || s.WaitDays != 90 || len(s.Trustees) != 2 {
		t.Fatalf("finished: %+v", s)
	}
	wantCode(t, x.b.SetupEmergency(two, 2, 14), CodeInvalid) // there is one
	verified(t, bob, w.phone)
	id := bob.requestEmergency(t, w.phone.acct())
	if v := x.emergency(); len(v.Requests) != 1 || v.Requests[0].ID != id.String() || v.Requests[0].State != "own" || v.Requests[0].Seen != nil {
		t.Fatalf("against the own account: %+v", v.Requests)
	}
	if len(alertsOf(t, x, alertEmergencyRequest)) != 1 {
		t.Fatal("the alarm waits for the next sync")
	}
	w.net.emergencies = func(l sync.EmergencyRequestList) sync.EmergencyRequestList {
		l.Requests[0].Vetoed = true
		return l
	}
	if r := x.emergency().Requests; len(r) != 0 {
		t.Fatalf("vetoed: %+v", r)
	}
	w.net.emergencies = nil
	must(t, x.b.RevokeEmergency())
	if v := x.emergency(); v.Setup != nil || len(v.Requests) != 0 {
		t.Fatalf("revoked: %+v", v)
	}
	x.known(dave)
	must(t, x.b.SetupEmergency(append(two, dave.acct().String()), 2, 14))
	if s := x.emergency().Setup; s == nil || !s.Ready || s.Threshold != 2 || len(s.Trustees) != 3 {
		t.Fatalf("two of three: %+v", s)
	}
}

// TestEmergencySetupLost: a setup whose entry never reached the server leaves nothing behind.
func TestEmergencySetupLost(t *testing.T) {
	w, x := paired(t)
	var who []string
	for _, name := range []string{"bob", "carol", "dave"} {
		b := w.account(name, name+"-laptop")
		x.known(b)
		who = append(who, b.acct().String())
	}
	w.net.appendFailAt = w.net.appends + 1
	err := x.app.s.setupEmergency(w.ctx, who, 3, 3)
	if _, active := x.app.s.d.Log().ActiveEmergency(); active || err == nil {
		t.Fatalf("the device keeps what the server did not take: %v", err)
	}
	for n := 1; ; n++ {
		w.net.failAt = w.net.calls + n
		err := x.b.SetupEmergency(who, 3, 3)
		w.net.failAt = 0
		if x.app.LockState() == Locked {
			must(t, x.b.Unlock())
		}
		_, serr := x.b.SyncNow()
		must(t, serr)
		v := x.emergency().Setup
		if err == nil && (v == nil || !v.Ready) {
			t.Fatalf("call %d: reported a setup that is not there: %+v", n, v)
		}
		if v == nil {
			continue
		}
		if !v.Ready {
			must(t, x.b.FinishEmergency())
		}
		if v := x.emergency().Setup; v == nil || !v.Ready {
			t.Fatalf("call %d: %+v", n, v)
		}
		return
	}
}

// trusteeOf makes the app and carol the trustees of bob.
func trusteeOf(t *testing.T) (w *world, x *desk, bob, carol *other) {
	t.Helper()
	w, x = paired(t)
	bob, carol = w.account("bob", "bob-laptop"), w.account("carol", "carol-laptop")
	bob.put(bob.personal(), logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "Testament"})
	trustees(t, bob, w.phone, carol)
	x.known(bob)
	return w, x, bob, carol
}

// TestEmergencyApprove (12 EA-14 to EA-18): a trustee sees who asks and until when it waits, and approves after that once.
func TestEmergencyApprove(t *testing.T) {
	w, x, bob, carol := trusteeOf(t)
	v := x.emergency()
	if len(v.Trusts) != 1 || v.Trusts[0] != (EmergencyTrust{AccountID: bob.acct().String(), Name: v.Trusts[0].Name, Threshold: 2, WaitDays: 3}) {
		t.Fatalf("trusts %+v", v.Trusts)
	}
	id := carol.requestEmergency(t, bob.acct()).String()
	calls := w.net.calls
	hash := logs.Hash{}.String()
	for _, c := range [][2]string{{id, "zz"}, {id, hash[2:]}, {id, hash + "00"}, {id, hash + "zz"}, {"zz", hash},
		{"zz", hash + "zz"}, {"zz", "00"}} {
		wantCode(t, x.app.s.approveEmergency(w.ctx, c[0], c[1]), CodeNotFound)
	}
	if w.net.calls != calls {
		t.Fatal("the server was asked for something that names no request")
	}
	wantCode(t, x.b.ApproveEmergency(id, logs.Hash{}.String()), CodeChanged) // not the one shown
	r := x.emergency().Requests
	if len(r) != 1 || r[0].State != "waiting" || r[0].Seen == nil || r[0].ReleaseAt == nil || r[0].Requester != uncompared("", carol.acct()) || r[0].Shares != 0 {
		t.Fatalf("waiting %+v", r)
	}
	hash = r[0].Hash
	wantCode(t, x.b.ApproveEmergency(id, hash), CodeInvalid)
	w.clock.advance(emergencyWait * time.Second)
	if x.app.LockState() == Locked {
		must(t, x.b.Unlock())
	}
	if r := x.emergency().Requests; r[0].State != "ready" {
		t.Fatalf("after the waiting period %+v", r)
	}
	must(t, x.b.ApproveEmergency(id, hash))
	if r := x.emergency().Requests; r[0].State != "released" {
		t.Fatalf("approved %+v", r)
	}
	wantCode(t, x.b.ApproveEmergency(id, hash), CodeChanged)
	w.net.emergencies = func(l sync.EmergencyRequestList) sync.EmergencyRequestList {
		l.Requests[0].Requester = bob.acct() // not who signed it
		return l
	}
	if v := x.emergency(); v.Requests[0].State != "invalid" || v.Requests[0].Hash != "" {
		t.Fatalf("listed under another name: %+v", v)
	}
	for cut := range 8 { // EA-32: each of the three lists
		w.net.sharesCut = cut&1 != 0
		w.net.emergencies = func(l sync.EmergencyRequestList) sync.EmergencyRequestList {
			l.Truncated, l.OwnTruncated = cut&2 != 0, cut&4 != 0
			return l
		}
		if v := x.emergency(); v.Incomplete != (cut != 0) {
			t.Fatalf("cut %d: %+v", cut, v)
		}
	}
}

// TestEmergencyViewFails: a call that fails shows, as an error or as what could not be checked.
func TestEmergencyViewFails(t *testing.T) {
	w, x, bob, _ := released(t)
	whole := x.emergency()
	open := func(v EmergencyView) bool { // the trust or the request says that it could not be checked, and neither is missing
		return len(v.Trusts) == 1 && len(v.Requests) == 1 && (v.Requests[0].State == "unchecked" ||
			v.Trusts[0].Threshold == 0 && (v.Requests[0].State != "mine" || v.Requests[0].Needed != 0))
	}
	if r := whole.Requests[0]; open(whole) || r.State != "mine" || r.Shares != 2 || r.Needed != 2 {
		t.Fatalf("%+v", whole)
	}
	for n := 1; ; n++ {
		w.net.failAt = w.net.calls + n
		v, err := x.b.GetEmergency()
		if w.net.calls < w.net.failAt {
			must(t, err)
			break
		}
		if err == nil && !open(v) {
			t.Errorf("call %d failed, and nobody was told: %+v", n, v)
		}
	}
	w.net.failAt = 0
	w.net.hideLog = bob.acct()
	if v := x.emergency(); len(v.Trusts) != 1 || v.Trusts[0] != (EmergencyTrust{AccountID: whole.Trusts[0].AccountID, Name: whole.Trusts[0].Name}) {
		t.Fatalf("without the owner's log: %+v", v.Trusts)
	}
}

// TestRequestState: what the user can do about a request.
func TestRequestState(t *testing.T) {
	bad := errors.New("bad")
	for want, v := range map[string][]sync.EmergencyRequestView{
		"unchecked": {{Err: sync.ErrPeerLog}, {Err: sync.ErrPeerLog, Own: true}, {Err: sync.ErrPeerLog, Mine: true}},
		"invalid":   {{Err: bad}, {Err: bad, Mine: true}},
		"own":       {{Own: true}, {Own: true, Err: bad}}, // an alarm either way (EA-22)
		"mine":      {{Mine: true}},
		"released":  {{Released: true}, {Released: true, ReleaseAt: 11}},
		"waiting":   {{ReleaseAt: 11}},
		"ready":     {{ReleaseAt: 10}, {ReleaseAt: 9}},
	} {
		for _, r := range v {
			if got := requestState(r, 10); got != want {
				t.Errorf("%+v: %s, want %s", r, got, want)
			}
		}
	}
}

// released is trusteeOf with a request of the app that carol released her share for.
func released(t *testing.T) (w *world, x *desk, bob *other, id string) {
	t.Helper()
	w, x, bob, carol := trusteeOf(t)
	must(t, x.b.RequestEmergency(bob.acct().String()))
	id = x.emergency().Requests[0].ID
	_, err := carol.eng.EmergencyRequests(w.ctx, w.srv.Session(carol.acct())) // the first sight
	must(t, err)
	w.clock.advance(emergencyWait * time.Second)
	rid, _ := parseID(id)
	carol.approveEmergency(t, rid)
	must(t, x.b.Unlock())
	return w, x, bob, id
}

// TestOpenEmergency (12 EA-24, EA-25): with enough shares the app opens the owner's account beside the own one, and the lock
// screen changes between them.
func TestOpenEmergency(t *testing.T) {
	w, x, bob, carol := trusteeOf(t)
	wantCode(t, x.b.RequestEmergency("zz"), CodeNotFound)
	wantCode(t, x.b.RequestEmergency(carol.acct().String()), CodeInvalid) // no contact
	must(t, x.b.RequestEmergency(bob.acct().String()))
	r := x.emergency().Requests
	if len(r) != 1 || r[0].State != "mine" || r[0].Shares != 1 || r[0].Needed != 2 {
		t.Fatalf("own request %+v", r)
	}
	id := r[0].ID
	w.net.hideLog = bob.acct()
	if r := x.emergency().Requests; r[0].State != "unchecked" || r[0].Needed != 0 {
		t.Fatalf("own request without the owner's log %+v", r)
	}
	w.net.hideLog = logs.ID{}
	wantCode(t, x.b.OpenEmergency(id, "bob", nil), CodeInvalid)     // a share is missing
	carol.eng.EmergencyRequests(w.ctx, w.srv.Session(carol.acct())) //nolint:errcheck // the first sight
	w.clock.advance(emergencyWait * time.Second)
	rid, _ := parseID(id)
	carol.approveEmergency(t, rid)
	if x.app.LockState() == Locked {
		must(t, x.b.Unlock())
	}
	if r := x.emergency().Requests; r[0].Shares != 2 {
		t.Fatalf("released %+v", r)
	}
	calls := w.net.calls
	wantCode(t, x.b.OpenEmergency("zz", "bob", nil), CodeNotFound)
	if w.net.calls != calls {
		t.Fatal("the server was asked for something that names no request")
	}
	wantCode(t, x.b.OpenEmergency(id, "carol", nil), CodeNotFound) // another account
	if x.app.LockState() != Unlocked {
		t.Fatal("a refused opening locks")
	}
	setup, err := x.b.GetSetup()
	must(t, err)
	if len(setup.Accounts) != 0 || setup.Accounts == nil {
		t.Fatalf("one account: %+v", setup)
	}

	unused := func(when string) {
		t.Helper()
		if ls, _ := os.ReadDir(filepath.Join(x.dir, dirAccounts)); x.app.dir != x.dir || x.app.LockState() != Locked || len(ls) != 0 {
			t.Fatalf("%s: ends in %s, %s, %v", when, x.app.dir, x.app.LockState(), ls)
		}
		must(t, x.b.Unlock())
	}
	locked := make(chan struct{})
	w.net.onAnonymous = func() { // the user locks while the server takes its time
		go func() {
			x.app.Lock()
			close(locked)
		}()
		for !x.app.gate.requested() {
			time.Sleep(time.Millisecond)
		}
	}
	wantCode(t, x.b.OpenEmergency(id, "bob", nil), CodeLocked)
	<-locked
	w.net.onAnonymous = nil
	unused("a lock while the owner's keys are fetched")
	tell := x.app.cfg.OnLock
	lock, unlock := func() error { x.app.lockLocked(); return nil }, func() error {
		rec, err := x.app.loadRecord()
		must(t, err)
		ps, err := x.app.storedPlatformSecret(w.ctx, rec, "")
		must(t, err)
		return x.app.finishUnlock(w.ctx, rec, ps)
	}
	for name, steps := range map[string][]func() error{"locked": {lock}, "unlocked": {unlock}, "locked and unlocked": {lock, unlock}} {
		x.app.cfg.OnLock = func(string) { // right after the own account was closed
			x.app.mu.Lock()
			defer x.app.mu.Unlock()
			for _, step := range steps {
				must(t, step())
			}
		}
		wantCode(t, x.b.OpenEmergency(id, "bob", nil), CodeLocked)
		x.app.cfg.OnLock = tell
		x.app.Lock()
		unused(name + " before the join")
	}

	f := newFakeTPM()
	x.app.cfg.TPM, x.app.s.rec.KeyStore = f, keystore.KindTPM2
	wantCode(t, x.b.OpenEmergency(id, "bob", nil), CodeTPMPINRequired) // the own device is in the TPM
	x.app.s.rec.KeyStore = x.store.Kind()
	x.app.cfg.Store = nil
	wantCode(t, x.b.OpenEmergency(id, "bob", nil), CodeUnavailable)
	if x.app.LockState() != Unlocked {
		t.Fatal("the own account was closed for an opening that cannot succeed")
	}
	x.app.cfg.Store = x.store
	x.store.createErr = errors.New("no key store")
	if err := x.b.OpenEmergency(id, "bob", nil); err == nil {
		t.Fatal("opened without a key store")
	}
	x.store.createErr = nil
	must(t, x.b.SwitchAccount("")) // nothing is left of the setup
	unused("a failed opening")

	must(t, x.b.OpenEmergency(id, " bob ", nil))
	acc, err := x.b.GetAccount()
	must(t, err)
	if acc.Handle != "bob" || !slices.Contains(titlesOf(t, x), "Testament") {
		t.Fatalf("opened %+v", acc)
	}
	wantCode(t, x.b.SwitchAccount(""), CodeInvalid) // unlocked
	x.app.Lock()
	setup, err = x.b.GetSetup()
	must(t, err)
	want := []AccountChoice{{Handle: handle}, {ID: bob.acct().String(), Handle: "bob", Current: true}}
	if !slices.Equal(setup.Accounts, want) {
		t.Fatalf("accounts %+v", setup.Accounts)
	}
	for _, id := range []string{"..", logs.NewID().String()} {
		wantCode(t, x.b.SwitchAccount(id), CodeNotFound)
	}
	must(t, x.b.SwitchAccount(""))
	must(t, x.b.Unlock())
	if acc, _ := x.b.GetAccount(); acc.Handle != handle {
		t.Fatalf("back in %+v", acc)
	}
	wantCode(t, x.b.OpenEmergency(id, "bob", nil), CodeAccountOpen)
	wantCode(t, x.b.RemoveAccount(bob.acct().String()), CodeInvalid) // unlocked
	x.app.Lock()
	x.app.newState, x.app.setupRefused, x.app.status.last = true, true, w.clock.Now()
	must(t, x.b.SwitchAccount(bob.acct().String()))
	if x.app.newState || x.app.setupRefused || !x.app.status.last.IsZero() {
		t.Fatal("the other account takes over the state of the own one")
	}
	must(t, x.b.Unlock())
	x.app.Lock()
	wantCode(t, x.b.RemoveAccount(""), CodeInvalid)
	wantCode(t, x.b.RemoveAccount("zz"), CodeNotFound)
	if err := x.b.RemoveAccount(logs.NewID().String()); err == nil {
		t.Fatal("removed an account that is not here")
	}
	kept := len(x.store.secrets)
	must(t, x.b.RemoveAccount(bob.acct().String()))
	if len(x.store.secrets) != kept-1 {
		t.Fatal("its key is still in the key store")
	}
	unused("the other account removed")
	// It can be opened again, now in the TPM as the own account, without a key store of the system.
	x.app.s.rec.KeyStore, x.app.cfg.Store = keystore.KindTPM2, nil
	must(t, x.b.OpenEmergency(id, "bob", ptr("123456")))
	x.app.cfg.Store = x.store
	if len(f.pins) != 1 || x.app.s.rec.KeyStore != keystore.KindTPM2 {
		t.Fatalf("not in the TPM: %q", x.app.s.rec.KeyStore)
	}
	x.app.Lock()
	dir := x.app.dir
	must(t, x.app.removeData())
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("after the removal: %v", err)
	}
	unused("the other account's data removed")

	must(t, x.b.OpenEmergency(id, "bob", nil))
	x.app.Lock()
	must(t, x.b.SwitchAccount(""))
	must(t, x.app.removeData()) // the own account is deleted: the other one stays reachable, and a new one can be set up
	setup, err = x.b.GetSetup()
	must(t, err)
	if len(setup.Accounts) != 1 || setup.Accounts[0].Current {
		t.Fatalf("without the own account %+v", setup)
	}
	must(t, x.b.SwitchAccount(bob.acct().String()))
	must(t, x.b.SwitchAccount(""))
}
