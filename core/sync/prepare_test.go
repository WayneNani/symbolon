package sync_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/emergency"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// restored is x's device after a restart: it holds no identity until it loads one.
func (x *dev) restored(name string) *account.Device {
	x.w.t.Helper()
	d, err := account.Restore(x.d.Log(), x.d.Saved(), opts(name))
	ok(x.w.t, err)
	if d.Identity() != nil {
		x.w.t.Fatal("setup: the identity is loaded")
	}
	return d
}

// addsPasskey extends the account log on x.
func (x *dev) addsPasskey() {
	x.w.t.Helper()
	out, err := x.d.AddPasskey(bytes.Repeat([]byte{1}, 32), logs.NewID(), []byte("c"), true, "key")
	ok(x.w.t, err)
	ok(x.w.t, x.e.Publish(x.w.ctx, out))
}

// TestCurrentIdentity: a device without the identity, or with one that a rotation it knows of replaced, loads the
// current one or says why it cannot.
func TestCurrentIdentity(t *testing.T) {
	w := newWorld(t)
	x := w.create("alice")
	y := x.pair("phone")
	d := y.restored("phone")
	fl := y.withFaults(failOn("GetEnvelopes"))
	_, err := y.e.CurrentIdentity(w.ctx, d)
	want(t, err, errBoom)
	fl.hook = nil
	id, err := y.e.CurrentIdentity(w.ctx, d)
	ok(t, err)
	if id == nil || id != d.Identity() {
		t.Fatal("no identity")
	}
	fl.hook = failOn("GetEnvelopes")
	_, err = y.e.CurrentIdentity(w.ctx, d) // nothing to load
	ok(t, err)
	fl.hook = nil
	rotate(t, x)
	ok(t, d.Sync(w.entries(accountLog(x)))) // the log of the rotation, but not its account key
	_, err = y.e.CurrentIdentity(w.ctx, d)
	want(t, err, account.ErrAKOutdated)
}

func (w *world) entries(id logs.LogID) []*logs.Entry {
	w.t.Helper()
	var out []*logs.Entry
	for _, b := range w.srv.Log(id) {
		e, err := logs.Decode(b)
		ok(w.t, err)
		out = append(out, e)
	}
	return out
}

// TestAgentWithoutIdentity: an approval on a device whose last sync broke off before the identity loads it; without it
// the request is not offered and there is no hint table (AG-30).
func TestAgentWithoutIdentity(t *testing.T) {
	s := newAgentScene(t)
	r := s.ask(t, "forgejo")
	fl := s.x.withFaults(nil)
	_, err := s.x.e.LoadKeyring(s.w.ctx, s.x.d)
	ok(t, err)
	_, err = s.x.e.SyncVault(s.w.ctx, s.x.vault)
	ok(t, err)
	d := s.x.restored("alice")
	fl.hook = failOn("GetEnvelopes")
	decide := func() error {
		_, err := s.x.e.DecideAgent(s.w.ctx, s.relay, d, []logs.ID{s.x.vault}, r.Request, r.Hash(), true)
		return err
	}
	want(t, decide(), errBoom)
	_, err = s.x.e.AgentHints(s.w.ctx, d, []logs.ID{s.x.vault})
	want(t, err, errBoom)
	fl.hook = nil
	ok(t, decide())
	tab, err := s.x.e.AgentHints(s.w.ctx, d, []logs.ID{s.x.vault})
	ok(t, err)
	if len(tab.Agents) != 1 || tab.Agents[0].Agent != r.Agent {
		t.Fatal("hint table without the agent")
	}
	if len(s.relay.decisions) != 1 {
		t.Fatal("no decision")
	}
}

// TestEmergencyWithoutIdentity: setting up, requesting and approving emergency access load the identity first; without
// it nothing is uploaded.
func TestEmergencyWithoutIdentity(t *testing.T) {
	s := newEmWorld(t, "t1", "t2")
	w, o, t1, t2 := s.w, s.owner, s.trustees[0], s.trustees[1]
	step := func(x *dev, name string, op func(d *account.Device) error) {
		t.Helper()
		d := x.restored(name)
		x.d = d // the engine's device
		fl := x.withFaults(failOn("GetEnvelopes"))
		n := len(w.srv.Log(accountLog(x)))
		want(t, op(d), errBoom)
		if len(w.srv.Log(accountLog(x))) != n {
			t.Fatalf("%s: uploaded without the identity", name)
		}
		fl.hook = nil
		ok(t, op(d))
	}
	step(o, "owner", func(d *account.Device) error {
		_, err := o.e.SetupEmergency(w.ctx, d, o.em(), sync.EmergencyParams{Threshold: 2, Wait: emWait, Trustees: s.ids()})
		return err
	})
	var id logs.ID
	step(t1, "t1", func(d *account.Device) (err error) {
		id, err = t1.e.RequestEmergency(w.ctx, d, t1.em(), acct(o))
		return err
	})
	want(t, t2.e.ApproveEmergency(w.ctx, t2.d, t2.em(), id), emergency.ErrWaiting) // first sight
	w.clock += emWait
	step(t2, "t2", func(d *account.Device) error { return t2.e.ApproveEmergency(w.ctx, d, t2.em(), id) })
}

// TestOvertakenEntry (04 SY-3): an entry for a position that another writer took meanwhile is a conflict.
func TestOvertakenEntry(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	b, c := f.join(t, "bob"), f.join(t, "carol")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleAdmin, b)
	served := w.entries(vaultID(v))
	en := vaultEntry(t, v, served[len(served)-1], a, logs.TypeSetRole,
		logs.VaultSetRoleBody{Principal: acct(b), Role: logs.RoleRead, Head: a.lastHead(v)})
	b.mustRead(t, v, 1)
	b.grant(t, v, logs.RoleRead, c)
	fl := a.withFaults(failOn("AppendLog")) // nothing is uploaded
	want(t, a.e.AppendVault(w.ctx, v, []*logs.Entry{en}), sync.ErrConflict)
	served = w.entries(vaultID(v))
	ahead := vaultEntry(t, v, served[len(served)-1], a, logs.TypeAnchor, logs.AnchorBody{})
	ahead = vaultEntry(t, v, ahead, a, logs.TypeAnchor, logs.AnchorBody{})
	want(t, a.e.AppendVault(w.ctx, v, []*logs.Entry{ahead}), logs.ErrChain) // no race: an entry before it is missing
	fl.hook = nil
}

// TestPreparedBeyondCopy (04 SY-8): another own device extended or rotated the account and then wrote into the vault and
// org logs. An operation that prepares an entry fetches the account log again, checks AN-2 with it and signs with the
// identity in force then.
func TestPreparedBeyondCopy(t *testing.T) {
	for _, rotated := range []bool{false, true} {
		f := newFam(t)
		w, a, org := f.w, f.a, f.org.Org
		v := a.sharedVault(t)
		y := a.pair("phone")
		y.mustRead(t, v, 1)
		_, err := y.e.SyncOrg(w.ctx, org)
		ok(t, err)
		if rotated {
			rotate(t, y)
		} else {
			y.addsPasskey()
		}
		ok(t, y.e.AnchorOrg(w.ctx, y.d, org))
		ok(t, y.e.RotateVault(w.ctx, y.d, v))
		at := a.d.Log().Len()
		ok(t, a.e.AnchorOrg(w.ctx, a.d, org))
		if a.d.Log().Len() == at {
			t.Fatal("the account log was not fetched again")
		}
		ok(t, a.e.RotateVault(w.ctx, a.d, v))
		for _, id := range []logs.LogID{vaultID(v), orgID(org)} {
			l := w.entries(id)
			if ref := l[len(l)-1].Signers[0].Ref; ref != a.d.Log().Head() {
				t.Fatalf("signed at %v, want %v", ref, a.d.Log().Head())
			}
		}
	}
}

// TestPreparedWithoutIdentity: a device that cannot sign prepares nothing.
func TestPreparedWithoutIdentity(t *testing.T) {
	f := newFam(t)
	a := f.a
	d := a.restored("alice")
	a.withFaults(func(op string, _ logs.ID) error { t.Fatalf("%s", op); return nil })
	want(t, a.e.AnchorOrg(f.w.ctx, d, f.org.Org), sync.ErrNoKey)
}

// TestPreparedBeforeRotation: an entry signed before another own device rotated the account is not uploaded once the
// checks before the upload learn of the rotation: it would wait for an anchor (03 AN-1).
func TestPreparedBeforeRotation(t *testing.T) {
	f := newFam(t)
	w, a, org := f.w, f.a, f.org.Org
	v, err := a.e.CreateVault(w.ctx, a.d, logs.VaultShared, &org)
	ok(t, err)
	y := a.pair("phone")
	_, err = y.e.SyncOrg(w.ctx, org)
	ok(t, err)
	served := w.entries(vaultID(v))
	en := vaultEntry(t, v, served[len(served)-1], a, logs.TypeAnchor, logs.AnchorBody{})
	rotate(t, y)
	ok(t, y.e.AnchorOrg(w.ctx, y.d, org))
	err = a.e.AppendVault(w.ctx, v, []*logs.Entry{en})
	want(t, err, sync.ErrConflict)
	if !strings.Contains(err.Error(), "rotated") || len(w.entries(vaultID(v))) != len(served) {
		t.Fatalf("uploaded, or another reason: %v", err)
	}
}
