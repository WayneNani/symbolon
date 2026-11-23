package sync_test

import (
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

func TestPeerLogAndIdentities(t *testing.T) {
	f := newFam(t)
	a, b := f.a, f.join(t, "bob")
	_, err := a.e.PeerLog(f.w.ctx, acct(a))
	want(t, err, sync.ErrInvalid)
	l, err := a.e.PeerLog(f.w.ctx, acct(b))
	ok(t, err)
	if l.Ref() != b.d.Log().Ref() {
		t.Fatal("peer log of another account")
	}
	s := a.withSpy()
	s.getLog = func(logs.LogID, uint64) error { return errBoom }
	_, err = a.e.PeerLog(f.w.ctx, acct(b))
	want(t, err, errBoom)

	ids, err := b.e.Identities(f.w.ctx, b.d)
	ok(t, err)
	if len(ids) != 1 {
		t.Fatalf("%d identities before a rotation", len(ids))
	}
	rotate(t, b)
	ids, err = b.e.Identities(f.w.ctx, b.d)
	ok(t, err)
	if len(ids) != 2 || ids[0].Kid() != b.d.Identity().Kid() {
		t.Fatalf("%d identities after a rotation", len(ids))
	}
	sb := b.withSpy()
	sb.getEnvs = func([]byte) error { return errBoom }
	_, err = b.e.Identities(f.w.ctx, b.d)
	want(t, err, errBoom)
}

// TestSeeEmergency: the first sight is recorded on the holder's clock and never moved by a later sight, also
// across a restart (12 EA-14).
func TestSeeEmergency(t *testing.T) {
	w := newWorld(t)
	x := w.create("trustee")
	req, owner, auth := logs.Hash{9}, logs.ID{1}, logs.ID{2}
	if _, ok := x.e.Emergency(req); ok {
		t.Fatal("unseen request has a record")
	}
	want(t, x.e.EmergencyReleased(w.ctx, req), sync.ErrNotFound)
	r, err := x.e.SeeEmergency(w.ctx, req, owner, auth)
	ok(t, err)
	if r.Seen != w.clock || r.Owner != owner || r.Authority != auth || r.Released {
		t.Fatalf("record %+v", r)
	}
	first := w.clock
	w.clock += 1000
	_, err = x.e.SeeEmergency(w.ctx, logs.Hash{3}, owner, auth) // a second request sorts before the first
	ok(t, err)
	x.reopen()
	r, err = x.e.SeeEmergency(w.ctx, req, owner, auth)
	ok(t, err)
	if r.Seen != first {
		t.Fatal("first sight moved")
	}
	ok(t, x.e.EmergencyReleased(w.ctx, req))
	x.reopen()
	got, found := x.e.Emergency(req)
	if !found || !got.Released || got.Seen != first {
		t.Fatalf("record after restart %+v", got)
	}
	e, err := x.open(func(c *sync.Config) { c.Store = failingStore{Store: x.store, save: errBoom} })
	ok(t, err)
	_, err = e.SeeEmergency(w.ctx, logs.Hash{4}, owner, auth)
	want(t, err, errBoom)
}
