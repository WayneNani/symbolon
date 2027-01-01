package mobile

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/vaultapp"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// compared makes who a contact of o whose safety number was compared.
func (o *device) compared(who logs.ID) {
	o.w.t.Helper()
	_, err := o.eng.Contact(o.w.ctx, who)
	must(o.w.t, err)
	sn, err := o.eng.SafetyNumber(who)
	must(o.w.t, err)
	must(o.w.t, o.eng.VerifyContact(o.w.ctx, who, sn))
}

// TestEmergency (12): the phone sets emergency access up and ends it, asks for access as a trustee and approves after the
// waiting period. What each step checks is tested in internal/vaultapp.
func TestEmergency(t *testing.T) {
	w := newWorld(t)
	p := w.phone()
	p.pair()
	o, v := w.stranger()
	o2, _ := w.stranger()
	me, bob, carol := w.laptop.d.Log().Account(), o.d.Log().Account(), o2.d.Log().Account()
	w.srv.SetRole(v, carol, memserver.RoleRead) // bob's vault connects all three at the server
	p.net.handles = map[string]logs.ID{"bob": bob, "carol": carol}
	view := func() vaultapp.EmergencyView {
		t.Helper()
		v, err := read[vaultapp.EmergencyView](p.app.Emergency())
		must(t, err)
		return v
	}
	if v := view(); v.Setup != nil || len(v.Trusts) != 0 || len(v.Requests) != 0 || v.Incomplete {
		t.Fatalf("nothing set up: %+v", v)
	}
	for name := range p.net.handles {
		c, err := read[vaultapp.ContactView](p.app.AddContact(name))
		must(t, err)
		must(t, p.app.VerifyContact(c.AccountID, c.SafetyNumber))
	}
	must(t, p.app.SetupEmergency(bob.String()+" "+carol.String(), 2, 14))
	if s := view().Setup; s == nil || !s.Ready || s.Threshold != 2 || s.WaitDays != 14 || len(s.Trustees) != 2 || s.Trustees[0] == s.Trustees[1] {
		t.Fatalf("setup %+v", s)
	}
	if err := p.app.FinishEmergency(); !errors.Is(err, vaultapp.CodeNotFound) {
		t.Fatalf("nothing to finish: %v", err)
	}
	must(t, p.app.RevokeEmergency())
	if s := view().Setup; s != nil {
		t.Fatalf("revoked: %+v", s)
	}

	o.compared(me)
	o.compared(carol)
	conn := w.srv.Session(bob)
	_, err := o.eng.SetupEmergency(w.ctx, o.d, conn, sync.EmergencyParams{Threshold: 2, Wait: 3 * 24 * 3600, Trustees: []logs.ID{me, carol}})
	must(t, err)
	if ts := view().Trusts; len(ts) != 1 || ts[0] != (vaultapp.EmergencyTrust{AccountID: bob.String(), Name: "bob", Threshold: 2, WaitDays: 3}) {
		t.Fatalf("trusts %+v", ts)
	}
	must(t, p.app.RequestEmergency(bob.String()))
	mine := view().Requests
	if r := mine[0]; len(mine) != 1 || r != (vaultapp.EmergencyRequest{ID: r.ID, Hash: r.Hash, State: "mine", OwnerID: bob.String(), Owner: "bob",
		Requester: r.Requester, Shares: 1, Needed: 2}) {
		t.Fatalf("own request %+v", mine[0])
	}
	o2.compared(bob)
	id, err := o2.eng.RequestEmergency(w.ctx, o2.d, w.srv.Session(carol), bob)
	must(t, err)
	theirs := func() vaultapp.EmergencyRequest {
		t.Helper()
		rs := view().Requests
		i := slices.IndexFunc(rs, func(r vaultapp.EmergencyRequest) bool { return r.ID == id.String() })
		if i < 0 {
			t.Fatal("the request is missing")
		}
		return rs[i]
	}
	if r := theirs(); r.State != "waiting" || r.Seen == nil || deref(r.ReleaseAt) <= *r.Seen || r.Requester != "carol" {
		t.Fatalf("waiting %+v", r)
	}
	if err := p.app.ApproveEmergency(id.String(), theirs().Hash); !errors.Is(err, vaultapp.CodeInvalid) {
		t.Fatalf("too early: %v", err)
	}
	w.clock.advance(3 * 24 * time.Hour)
	if p.app.LockState() == vaultapp.Locked {
		must(t, p.app.Unlock())
	}
	must(t, p.app.ApproveEmergency(id.String(), theirs().Hash))
	if r := theirs(); r.State != "released" {
		t.Fatalf("approved %+v", r)
	}
}
