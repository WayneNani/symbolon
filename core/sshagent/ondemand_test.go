package sshagent

import (
	"bytes"
	"context"
	"runtime"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/items"
)

// unlocker is a test Unlocker: it records its calls and runs fn.
type unlocker struct {
	calls int
	fn    func(ctx context.Context) bool
}

func (u *unlocker) Unlock(ctx context.Context) bool {
	u.calls++
	return u.fn(ctx)
}

// onDemandAgent is a test agent with an Unlocker; keys "ed" (on demand, git signatures, confirmation) and "ec" are
// loaded.
func onDemandAgent(t *testing.T) (*testAgent, *unlocker) {
	t.Helper()
	ta := newTestAgent(t, 0)
	u := &unlocker{fn: func(context.Context) bool { return false }}
	ta.cfg.Unlocker = u
	ta.decide = func(Request) Decision { return Once }
	ta.loadOnDemand(t)
	return ta, u
}

func (ta *testAgent) loadOnDemand(t *testing.T) {
	t.Helper()
	ed, ec := keys(t)["ed"], keys(t)["ec"]
	ta.Load([]Key{
		{Blob: ed.PublicBlob(), Comment: "ed@example.org", OnDemand: true, Signer: keySigner{k: ed},
			Policy: Policy{Confirm: true, Namespaces: []string{"git"}}},
		{Blob: ec.PublicBlob(), Comment: "ec@example.org", Signer: keySigner{k: ec}, Policy: Policy{Namespaces: []string{"git"}}},
	})
}

func TestSuspendWithoutUnlocker(t *testing.T) {
	ta := newTestAgent(t, 0)
	ed := keys(t)["ed"]
	ta.Load([]Key{{Blob: ed.PublicBlob(), OnDemand: true, Signer: keySigner{k: ed}, Policy: Policy{Namespaces: []string{"git"}}}})
	ta.Suspend()
	if !ta.Locked() {
		t.Fatal("suspended agent not locked")
	}
	if got := identityList(t, ta.run(t, nil, msg(msgRequestIdentities, nil))[0]); len(got) != 0 {
		t.Fatalf("suspended agent without an unlocker lists %d keys", len(got))
	}
	if ta.sign(t, &session{}, ed, sshsig("git"), 0) != nil || len(ta.events) != 0 {
		t.Fatal("suspended agent without an unlocker answered")
	}
}

func TestSuspendKeepsOnDemandKeys(t *testing.T) {
	ta, u := onDemandAgent(t)
	ed, ec, host, host2 := keys(t)["ed"], keys(t)["ec"], keys(t)["host"], keys(t)["host2"]
	ta.decide = func(Request) Decision { return TenMinutes }
	if ta.sign(t, &session{}, ed, sshsig("git"), 0) == nil {
		t.Fatal("loaded key refused")
	}
	ta.Suspend()
	if !ta.Locked() || len(ta.cache) != 0 {
		t.Fatal("suspend kept the agent unlocked or the confirmation cache")
	}
	list := identityList(t, ta.run(t, nil, msg(msgRequestIdentities, nil))[0])
	if len(list) != 1 || list[string(ed.PublicBlob())] != "ed@example.org" {
		t.Fatalf("suspended identities %v", list)
	}
	// A second Suspend keeps them; a key that is not kept is not answered and not logged.
	ta.Suspend()
	if len(identityList(t, ta.run(t, nil, msg(msgRequestIdentities, nil))[0])) != 1 {
		t.Fatal("second suspend dropped the kept keys")
	}
	if ta.sign(t, &session{}, ec, sshsig("git"), 0) != nil || len(ta.events) != 1 {
		t.Fatal("key without unlock on demand answered while suspended")
	}
	// The kept policy is checked before the dialog: other namespaces and restricted destinations are refused
	// without asking.
	ta.refused(t, ta.sign(t, &session{}, ed, sshsig("file"), 0), "namespace")
	if e := ta.events[len(ta.events)-1]; e.Fingerprint != ed.Fingerprint() || e.Namespace != "file" {
		t.Fatalf("event %+v", e)
	}
	ta.Load([]Key{{Blob: ed.PublicBlob(), OnDemand: true, Signer: keySigner{k: ed},
		Policy: Policy{Restricted: true, Hosts: []items.SSHHostRule{{Key: host.PublicBlob()}}}}})
	ta.Suspend()
	bound := &session{}
	ta.run(t, bound, bindFrame(t, host2, sid(1), false))
	if len(identityList(t, ta.run(t, bound, msg(msgRequestIdentities, nil))[0])) != 0 {
		t.Fatal("kept key listed for another destination")
	}
	ta.refused(t, ta.sign(t, bound, ed, userauth(sid(1), ed, nil), 0), "destination")
	if u.calls != 0 {
		t.Fatalf("unlocker asked %d times for refused requests", u.calls)
	}
	// The kept key type selects the algorithm: an RSA request without SHA-2 is refused before the dialog.
	rsa := keys(t)["rsa"]
	ta.Load([]Key{{Blob: rsa.PublicBlob(), OnDemand: true, Signer: keySigner{k: rsa}, Policy: Policy{Namespaces: []string{"git"}}}})
	ta.Suspend()
	ta.refused(t, ta.sign(t, &session{}, rsa, sshsig("git"), 0), "algorithm")
	// Load and Lock drop the kept keys.
	ta.loadOnDemand(t)
	ta.Suspend()
	ta.loadOnDemand(t)
	ta.Lock()
	if len(identityList(t, ta.run(t, nil, msg(msgRequestIdentities, nil))[0])) != 0 {
		t.Fatal("lock kept the kept keys")
	}
	ta.loadOnDemand(t)
	ta.Suspend()
	ta.Load(nil)
	if len(identityList(t, ta.run(t, nil, msg(msgRequestIdentities, nil))[0])) != 0 {
		t.Fatal("load kept the kept keys")
	}
}

func TestUnlockOnDemand(t *testing.T) {
	ta, u := onDemandAgent(t)
	ed := keys(t)["ed"]
	ta.Suspend()
	// The user refuses.
	ta.refused(t, ta.sign(t, &session{}, ed, sshsig("git"), 0), "not unlocked")
	if u.calls != 1 || len(ta.asked) != 0 {
		t.Fatalf("unlocker %d, confirmations %d", u.calls, len(ta.asked))
	}
	if ta.queued() != 0 {
		t.Fatal("the request stayed in the dialog queue after the unlock dialog")
	}
	// The unlock loads the keys: the request is confirmed and signed, and one event is logged.
	u.fn = func(context.Context) bool { ta.loadOnDemand(t); return true }
	n := len(ta.events)
	if ta.sign(t, &session{peer: Peer{Program: "/usr/bin/git"}}, ed, sshsig("git"), 0) == nil {
		t.Fatal("request after unlock refused")
	}
	if len(ta.events) != n+1 || !ta.events[n].Allowed || ta.events[n].Program != "/usr/bin/git" || len(ta.asked) != 1 {
		t.Fatalf("events %+v, confirmations %d", ta.events[n:], len(ta.asked))
	}
	// The unlock succeeds but the key is not loaded again (the user disabled it, or it no longer loads).
	ta.Suspend()
	u.fn = func(context.Context) bool { ta.Load(nil); return true }
	ta.refused(t, ta.sign(t, &session{}, ed, sshsig("git"), 0), "locked")
	ta.loadOnDemand(t)
	ta.Suspend()
	u.fn = func(context.Context) bool { return true } // claims success, loads nothing
	ta.refused(t, ta.sign(t, &session{}, ed, sshsig("git"), 0), "locked")
}

func TestUnlockOnDemandQueue(t *testing.T) {
	ta, u := onDemandAgent(t)
	ed := keys(t)["ed"]
	ta.Suspend()
	u.fn = func(context.Context) bool { ta.loadOnDemand(t); return true }
	// The queue is full.
	ta.waiting = MaxWaiting + 1
	ta.refused(t, ta.sign(t, &session{}, ed, sshsig("git"), 0), "not unlocked")
	ta.waiting = 0
	// The context ends while another dialog is open.
	ta.dialog <- struct{}{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c := &fakeConn{in: bytes.NewReader(signReq(ed.PublicBlob(), sshsig("git"), 0))}
	noErr(t, ta.serveSession(ctx, c, &session{}))
	<-ta.dialog
	if a := answers(t, c.out.Bytes()); a[0].typ != msgFailure || ta.lastReason(t) != "not unlocked" || u.calls != 0 {
		t.Fatal("cancelled request not refused")
	}
	// Two requests: the first unlocks, the second waits for the dialog and finds the agent unlocked.
	release := make(chan struct{})
	u.fn = func(context.Context) bool {
		<-release
		ta.loadOnDemand(t)
		return true
	}
	done := make(chan []byte, 2)
	for range 2 {
		go func() {
			c := &fakeConn{in: bytes.NewReader(signReq(ed.PublicBlob(), sshsig("git"), 0))}
			_ = ta.serveSession(context.Background(), c, &session{})
			done <- c.out.Bytes()
		}()
	}
	for ta.queued() != 2 {
		runtime.Gosched()
	}
	close(release)
	for range 2 {
		if a := answers(t, <-done); a[0].typ != msgSignResponse {
			t.Fatal("request refused")
		}
	}
	if u.calls != 1 {
		t.Fatalf("unlocker asked %d times", u.calls)
	}
}

// queued returns the number of requests in the dialog queue.
func (a *Agent) queued() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.waiting
}

func TestSuspendAfterLifetime(t *testing.T) {
	ta := newTestAgent(t, time.Minute)
	ta.cfg.Unlocker = &unlocker{fn: func(context.Context) bool { return false }}
	ta.loadOnDemand(t)
	ta.clock.add(time.Minute)
	ta.Suspend()
	if len(identityList(t, ta.run(t, nil, msg(msgRequestIdentities, nil))[0])) != 0 {
		t.Fatal("keys of an expired agent kept")
	}
	// The lifetime also ends a suspension.
	ta.loadOnDemand(t)
	ta.Suspend()
	ta.lockAt = ta.clock.now()
	if ta.idle(keys(t)["ed"].PublicBlob()) != nil {
		t.Fatal("kept key after the lifetime")
	}
}

func TestIsSymbolon(t *testing.T) {
	ta := newTestAgent(t, 0)
	req := QueryRequest()
	got := ta.run(t, nil, req)[0]
	real := append([]byte{got.typ}, got.body...)
	if !IsSymbolon(real) {
		t.Fatal("own query answer not recognised")
	}
	names := func(ns ...string) []byte {
		b := []byte{msgSuccess}
		for _, n := range ns {
			b = str(b, []byte(n))
		}
		return b
	}
	for name, c := range map[string]struct {
		msg  []byte
		want bool
	}{
		"marker only":     {names(ExtSymbolon), true},
		"marker last":     {names("query", ExtSymbolon), true},
		"marker first":    {names(ExtSymbolon, "query"), true},
		"no marker":       {names("query", "session-bind@openssh.com"), false},
		"no names":        {names(), false},
		"empty":           {nil, false},
		"failure":         {[]byte{msgFailure}, false},
		"extension fail":  {append([]byte{msgExtensionFailure}, names(ExtSymbolon)[1:]...), false},
		"truncated name":  {append(names(ExtSymbolon), 0, 0, 0, 9, 'x'), false},
		"truncated count": {append(names(ExtSymbolon), 0, 0), false},
		"prefix":          {names(ExtSymbolon[:len(ExtSymbolon)-1]), false},
	} {
		if IsSymbolon(c.msg) != c.want {
			t.Errorf("%s: %v", name, !c.want)
		}
	}
}

// TestSignAfterLifetime: a sign request after the lifetime ended is refused even before the identities are listed
// again.
func TestSignAfterLifetime(t *testing.T) {
	ta := newTestAgent(t, time.Minute)
	ed := keys(t)["ed"]
	ta.load(t, map[string]Policy{"ed": {Namespaces: []string{"git"}}})
	ta.clock.add(time.Minute - time.Second)
	if ta.sign(t, &session{}, ed, sshsig("git"), 0) == nil {
		t.Fatal("refused before the end of the lifetime")
	}
	ta.clock.add(time.Second)
	if ta.sign(t, &session{}, ed, sshsig("git"), 0) != nil {
		t.Fatal("signed after the lifetime")
	}
}
