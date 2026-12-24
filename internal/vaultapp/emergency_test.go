package vaultapp

import (
	"slices"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

const emergencyWait = 72 * 3600

// verified makes b a verified contact of a.
func verified(t *testing.T, a, b *other) {
	t.Helper()
	_, err := a.eng.Contact(a.w.ctx, b.acct())
	must(t, err)
	sn, err := a.eng.SafetyNumber(b.acct())
	must(t, err)
	must(t, a.eng.VerifyContact(a.w.ctx, b.acct(), sn))
}

// trustees makes the accounts the trustees of owner, two of whom are needed; they read each other's logs. It returns the
// emergency authority.
func trustees(t *testing.T, owner *other, of ...*other) logs.ID {
	t.Helper()
	w := owner.w
	v := logs.NewID()
	must(t, w.srv.Session(owner.acct()).CreateVault(w.ctx, v))
	var ids []logs.ID
	for _, tr := range of {
		w.srv.SetRole(v, tr.acct(), memserver.RoleRead)
		verified(t, owner, tr)
		verified(t, tr, owner)
		ids = append(ids, tr.acct())
	}
	id, err := owner.eng.SetupEmergency(w.ctx, owner.d, w.srv.Session(owner.acct()), sync.EmergencyParams{Threshold: 2,
		Wait: emergencyWait, Trustees: ids})
	must(t, err)
	return id
}

func (o *other) requestEmergency(t *testing.T, owner logs.ID) logs.ID {
	t.Helper()
	id, err := o.eng.RequestEmergency(o.w.ctx, o.d, o.w.srv.Session(o.acct()), owner)
	must(t, err)
	return id
}

// TestEmergencyVeto (12 EA-20 to EA-23, OI-316): a request against the own account is an alarm at every sync until it is
// vetoed here: the emergency authority is removed, the keys are rotated and the server has no open request left.
func TestEmergencyVeto(t *testing.T) {
	w, x := paired(t)
	bob := w.account("bob", "bob-laptop")
	auth := trustees(t, w.phone, bob, w.account("carol", "carol-laptop"))
	_, err := x.b.SyncNow()
	must(t, err)
	if got := alertsOf(t, x, alertEmergencyRequest); len(got) != 0 {
		t.Fatalf("no request: %+v", got)
	}
	id := bob.requestEmergency(t, w.phone.acct())
	for range 2 {
		_, err = x.b.SyncNow()
		must(t, err)
		got := alertsOf(t, x, alertEmergencyRequest)
		if len(got) != 1 || got[0].Severity != severityAlarm || got[0].Detail != "" || got[0].At == nil ||
			got[0].Name != uncompared("", bob.acct()) || *got[0].Decision != decisionVeto {
			t.Fatalf("%+v", got)
		}
	}
	if ov, _ := x.b.GetOverview(); !ov.Alarm {
		t.Fatalf("%+v", ov)
	}
	alert := "emergency:" + id.String()
	wantCode(t, x.b.ResolveAlert(alert, decisionAcknowledge), CodeInvalid)
	x.app.Lock()
	w.net.signInErr = client.ErrUnavailable
	must(t, x.b.Unlock())
	if got := alertsOf(t, x, alertEmergencyRequest); len(got) != 0 { // the offline copy knows of no request
		t.Fatalf("offline %+v", got)
	}
	w.net.signInErr = nil
	_, err = x.b.SyncNow()
	must(t, err)
	must(t, x.b.ResolveAlert(alert, decisionVeto))
	if _, active := x.app.s.d.Log().ActiveEmergency(); active || !slices.Contains(w.net.revoked, auth) {
		t.Fatal("the emergency authority stays")
	}
	_, err = x.b.SyncNow()
	must(t, err)
	if got := alertsOf(t, x, alertEmergencyRequest); len(got) != 0 {
		t.Fatalf("after the veto: %+v", got)
	}
	if n := len(titlesOf(t, x)); n != 1 {
		t.Fatalf("%d items", n)
	}
	x.app.Lock()
	must(t, x.b.Unlock())
}

// TestEmergencyVetoSyncsFirst (05 §6 step 1, 03 AN-2): what another device wrote since the last sync of the app is taken
// in before the rotation of the veto, so that it does not stop the re-anchoring of its vault.
func TestEmergencyVetoSyncsFirst(t *testing.T) {
	w, x, v := secretsWorld(t)
	bob := w.account("bob", "bob-laptop")
	trustees(t, w.phone, bob, w.account("carol", "carol-laptop"))
	id := bob.requestEmergency(t, w.phone.acct())
	_, err := x.b.SyncNow()
	must(t, err)
	w.phone.put(v, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "written meanwhile"})
	must(t, x.b.ResolveAlert("emergency:"+id.String(), decisionVeto))
	st, err := x.b.SyncNow()
	must(t, err)
	if st.Problem != nil || len(st.FailedVaults) != 0 {
		t.Fatalf("sync after the veto %+v", st)
	}
	if err := x.app.s.eng.VaultLog(v).Pending(); err != nil {
		t.Fatalf("vault not re-anchored: %v", err)
	}
}

// TestEmergencyVetoOldServer (12 EA-23, 04 HD-12): a server that cannot store the vault rotations keeps the emergency
// authority from being removed, but it is told of the veto all the same: the waiting period would go on.
func TestEmergencyVetoOldServer(t *testing.T) {
	w, x, _ := secretsWorld(t)
	bob := w.account("bob", "bob-laptop")
	trustees(t, w.phone, bob, w.account("carol", "carol-laptop"))
	alert := "emergency:" + bob.requestEmergency(t, w.phone.acct()).String()
	_, err := x.b.SyncNow()
	must(t, err)
	w.net.oldServer = true
	wantCode(t, x.b.ResolveAlert(alert, decisionVeto), CodeServerUpdate)
	if _, active := x.app.s.d.Log().ActiveEmergency(); !active || x.app.s.d.AKEpoch() != 0 {
		t.Fatal("the rotation was begun")
	}
	_, err = x.b.SyncNow()
	must(t, err)
	if got := alertsOf(t, x, alertEmergencyRequest); len(got) != 0 {
		t.Fatalf("the server still holds the request: %+v", got)
	}
}

// TestEmergencyVetoFailures (12 EA-23): the removal of the emergency authority counts, also when the server refuses the
// veto; a rotation that breaks off locks the app, and the next unlock completes it.
func TestEmergencyVetoFailures(t *testing.T) {
	for name, fail := range map[string]func(w *world){
		"veto refused": func(w *world) { w.net.vetoErr = client.ErrUnavailable },
		"upload fails": func(w *world) { w.net.appendFailAt = w.net.appends + 3 },
	} {
		t.Run(name, func(t *testing.T) {
			w, x := paired(t)
			bob := w.account("bob", "bob-laptop")
			trustees(t, w.phone, bob, w.account("carol", "carol-laptop"))
			alert := "emergency:" + bob.requestEmergency(t, w.phone.acct()).String()
			_, err := x.b.SyncNow()
			must(t, err)
			fail(w)
			wantCode(t, x.b.ResolveAlert(alert, decisionVeto), CodeUnavailable)
			w.net.vetoErr, w.net.appendFailAt = nil, 0
			if x.app.LockState() == Locked {
				must(t, x.b.Unlock())
			}
			_, err = x.b.SyncNow()
			must(t, err)
			if _, active := x.app.s.d.Log().ActiveEmergency(); active || len(titlesOf(t, x)) != 1 {
				t.Fatal("the emergency authority stays")
			}
			// The request is over: it names an authority that is removed. No veto is offered, and none is possible.
			for _, a := range alertsOf(t, x, alertEmergencyRequest) {
				if a.Decision != nil {
					t.Fatalf("%+v", a)
				}
			}
			wantCode(t, x.app.s.veto(w.ctx), CodeInvalid)
		})
	}
}

// TestEmergencyUnverified (12 EA-22): a request that does not verify is an alarm too, and what is not shown one by one is
// counted; an incomplete list and a server that does not answer are warnings.
func TestEmergencyUnverified(t *testing.T) {
	w, x := paired(t)
	me := w.phone.acct()
	w.net.emergencies = func(sync.EmergencyRequestList) sync.EmergencyRequestList {
		l := sync.EmergencyRequestList{OwnTruncated: true, Truncated: true}
		for range maxRequestAlerts + 3 {
			l.Requests = append(l.Requests, sync.EmergencyRequest{ID: logs.NewID(), Owner: me, Requester: logs.NewID(),
				Request: []byte{1}})
		}
		l.Requests = append(l.Requests, sync.EmergencyRequest{ID: logs.NewID(), Owner: me, Vetoed: true},
			sync.EmergencyRequest{ID: logs.NewID(), Owner: logs.NewID(), Requester: logs.NewID()})
		return l
	}
	st, err := x.b.SyncNow()
	must(t, err)
	if st.State != "ok" {
		t.Fatalf("%+v", st)
	}
	got := alertsOf(t, x, alertEmergencyRequest)
	if len(got) != maxRequestAlerts || got[0].Detail != detailUnverified || got[0].Severity != severityAlarm ||
		got[0].Decision != nil { // no emergency access is set up: nothing to remove
		t.Fatalf("%+v", got)
	}
	for kind, detail := range map[string]string{alertEmergencyMore: "3", alertEmergencyUnverified: "1",
		alertEmergencyCutOwn: "", alertEmergencyCut: ""} {
		if a := alertsOf(t, x, kind); len(a) != 1 || a[0].Detail != detail {
			t.Errorf("%s: %+v", kind, a)
		}
	}
	w.net.emergencyErr = client.ErrUnavailable
	st, err = x.b.SyncNow()
	must(t, err)
	if a := alertsOf(t, x, alertEmergencyError); st.State != "ok" || len(a) != 1 || a[0].Detail != string(CodeUnavailable) {
		t.Fatalf("%+v %+v", st, a)
	}
}

// TestEmergencyTrustee (12 EA-20): a trustee sees the valid request of another trustee with the end of the waiting
// period, not its own request and none that is over.
func TestEmergencyTrustee(t *testing.T) {
	w, x := paired(t)
	bob, carol := w.account("bob", "bob-laptop"), w.account("carol", "carol-laptop")
	trustees(t, bob, w.phone, carol)
	w.phone.requestEmergency(t, bob.acct()) // the own one
	request := carol.requestEmergency(t, bob.acct())
	_, err := x.app.s.eng.Contact(w.ctx, bob.acct()) // the owner is a contact of this device
	must(t, err)
	_, err = x.b.SyncNow()
	must(t, err)
	got := alertsOf(t, x, alertEmergencyTrustee)
	if len(got) != 1 || got[0].Severity != severityInfo || got[0].Name != uncompared("", carol.acct()) ||
		got[0].Detail != uncompared("", bob.acct()) || got[0].Decision != nil ||
		*got[0].Until != iso(w.clock.Now().Add(emergencyWait*time.Second)) {
		t.Fatalf("%+v", got)
	}
	if got := alertsOf(t, x, alertEmergencyRequest); len(got) != 0 {
		t.Fatalf("%+v", got)
	}
	over := func(when string) {
		t.Helper()
		_, err = x.b.SyncNow()
		must(t, err)
		if got := alertsOf(t, x, alertEmergencyTrustee); len(got) != 0 {
			t.Fatalf("%s: %+v", when, got)
		}
	}
	w.net.emergencies = func(l sync.EmergencyRequestList) sync.EmergencyRequestList {
		for i := range l.Requests {
			l.Requests[i].Vetoed = true
		}
		return l
	}
	over("vetoed")
	w.net.emergencies = nil
	w.clock.advance((emergencyWait + 1) * time.Second)
	if x.app.LockState() == Locked {
		must(t, x.b.Unlock())
	}
	s := x.app.s
	must(t, s.eng.ApproveEmergency(w.ctx, s.d, s.conn, request))
	over("released")
}

// TestEmergencyUsed (12 EA-22, AL-11): a device that emergency access added is an alarm until it is removed.
func TestEmergencyUsed(t *testing.T) {
	w, x := paired(t)
	bob, carol := w.account("bob", "bob-laptop"), w.account("carol", "carol-laptop")
	me := w.phone.acct()
	trustees(t, w.phone, bob, carol)
	id := bob.requestEmergency(t, me)
	_, err := carol.eng.EmergencyRequests(w.ctx, w.srv.Session(carol.acct())) // the first sight
	must(t, err)
	w.clock.advance((emergencyWait + 1) * time.Second)
	must(t, carol.eng.ApproveEmergency(w.ctx, carol.d, w.srv.Session(carol.acct()), id))
	act, err := bob.eng.CombineEmergency(w.ctx, bob.d, w.srv.Session(bob.acct()), id)
	must(t, err)
	tr := w.srv.Session(me)
	raw, err := tr.GetLog(w.ctx, logs.LogID{Kind: logs.KindAccount, ID: me}, 0)
	must(t, err)
	served, err := logs.DecodeEntries(raw)
	must(t, err)
	a, _ := w.phone.d.Log().Authority(act.Authority)
	kid := a.Bundle.B.Kid()
	envs, err := tr.GetEnvelopes(w.ctx, kid[:], 0)
	must(t, err)
	ae := account.Envelopes{}
	for _, e := range envs {
		ae[account.EnvelopeKey{Entry: served[*e.LogSeq].Hash(), Recipient: kid}] = e.Payload
	}
	d, out, err := account.JoinEmergency(me, account.EmergencyJoin{Served: served, Envelopes: ae, Authority: act.Authority,
		Secret: act.Secret}, account.Options{Platform: make([]byte, 32), Name: "bobs-pc",
		Storage: logs.StorageSoftware, Now: w.now})
	must(t, err)
	for _, e := range out.Account {
		must(t, tr.AppendLog(w.ctx, e.Log, sync.Append{Seq: e.Seq, Prev: e.Prev, Hash: e.Hash(), Bytes: e.Encode()}))
	}
	x.app.Lock()
	must(t, x.b.Unlock())
	got := alertsOf(t, x, alertEmergencyUsed)
	if len(got) != 1 || got[0].Severity != severityAlarm || got[0].Decision != nil || got[0].At == nil ||
		got[0].ID != "emergency-used:"+d.Authority().String() {
		t.Fatalf("%+v", got)
	}
	must(t, x.b.RemoveDevice(d.Authority().String()))
	if got := alertsOf(t, x, alertEmergencyUsed); len(got) != 0 {
		t.Fatalf("after the removal %+v", got)
	}
}
