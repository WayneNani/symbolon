package vaultapp

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/access"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/core/tlog"
	"github.com/WayneNani/symbolon/internal/devicelayer"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// alertsOf returns the alerts of a kind.
func alertsOf(t *testing.T, x *desk, kind string) []SecurityAlert {
	t.Helper()
	all, err := x.b.GetAlerts()
	must(t, err)
	var out []SecurityAlert
	for _, a := range all {
		if a.Kind == kind {
			out = append(out, a)
		}
	}
	return out
}

// TestAlertsAccountChanges (OI-75, AL-11): changes of the account log signed by another device wait in the
// notification area, grouped per signer, until the user acknowledges them; the acknowledgement is kept under K_state
// across a lock; changes of this device are its own and not shown; the history lists them all.
func TestAlertsAccountChanges(t *testing.T) {
	w, x := paired(t)
	if a := alertsOf(t, x, alertAccountChange); len(a) != 0 {
		t.Fatalf("alerts after pairing %+v", a)
	}
	// The phone adds a recovery-code set: eight add-authority entries in one alert.
	_, out, err := w.phone.d.AddRecoveryCodes()
	must(t, err)
	must(t, w.phone.eng.Publish(w.ctx, out))
	_, err = x.b.SyncNow()
	must(t, err)
	a := alertsOf(t, x, alertAccountChange)
	if len(a) != 1 || len(a[0].Changes) != 8 || a[0].Name != "phone" || a[0].Changes[0].Type != logs.TypeAddAuthority ||
		a[0].Changes[0].Kind != string(logs.AuthorityRecovery) || a[0].Decision == nil || *a[0].Decision != decisionAcknowledge ||
		a[0].At == nil || a[0].Severity != severityWarning {
		t.Fatalf("alerts %+v", a)
	}
	o, err := x.b.GetOverview()
	must(t, err)
	if o.Alerts == 0 || o.Alarm {
		t.Fatalf("overview %+v", o)
	}
	r, err := x.b.GetSecurityReport()
	must(t, err)
	if len(r.Events) == 0 || !r.Events[0].IsNew || r.Events[0].Kind != logs.TypeAddAuthority {
		t.Fatalf("history %+v", r.Events)
	}

	// Wrong decisions and unknown ids.
	wantCode(t, x.b.ResolveAlert(a[0].ID, decisionAccept), CodeInvalid)
	wantCode(t, x.b.ResolveAlert("account:0:1", decisionAcknowledge), CodeNotFound)
	must(t, x.b.ResolveAlert(a[0].ID, decisionAcknowledge))
	if a := alertsOf(t, x, alertAccountChange); len(a) != 0 {
		t.Fatalf("alerts after the acknowledgement %+v", a)
	}
	must(t, x.b.Lock())
	must(t, x.b.Unlock())
	if a := alertsOf(t, x, alertAccountChange); len(a) != 0 {
		t.Fatalf("alerts after a lock %+v", a)
	}

	// Another change by the phone waits again.
	_, out, err = w.phone.d.AddRecoveryCodes()
	must(t, err)
	must(t, w.phone.eng.Publish(w.ctx, out))
	_, err = x.b.SyncNow()
	must(t, err)
	a = alertsOf(t, x, alertAccountChange)
	if len(a) != 1 {
		t.Fatalf("alerts %+v", a)
	}
	// The app's own removal of the phone is not shown; the earlier change stays until acknowledged.
	must(t, x.b.RemoveDevice(w.phone.d.Authority().String()))
	if b := alertsOf(t, x, alertAccountChange); len(b) != 1 || b[0].ID != a[0].ID {
		t.Fatalf("alerts after an own change %+v", b)
	}
	must(t, x.b.ResolveAlert(a[0].ID, decisionAcknowledge))
	r, err = x.b.GetSecurityReport()
	must(t, err)
	if r.Events[0].Kind != logs.TypeRotate || r.Events[0].IsNew {
		t.Fatalf("history %+v", r.Events[:2])
	}
	removed := false
	for _, e := range r.Events {
		if e.Kind == logs.TypeRemoveAuthority {
			removed = e.Subject == "phone" && e.AuthorityKind == string(logs.AuthorityDevice)
		}
	}
	if !removed {
		t.Fatalf("history %+v", r.Events)
	}
}

// TestAlertsFile: an alerts file that does not open, decode or validate shows every change since the device joined
// again (fails towards more alerts); one that cannot be written fails the acknowledgement.
func TestAlertsFile(t *testing.T) {
	w, x := paired(t)
	_, out, err := w.phone.d.AddRecoveryCodes()
	must(t, err)
	must(t, w.phone.eng.Publish(w.ctx, out))
	_, err = x.b.SyncNow()
	must(t, err)
	a := alertsOf(t, x, alertAccountChange)
	must(t, x.b.ResolveAlert(a[0].ID, decisionAcknowledge))
	s := x.app.s
	path := filepath.Join(x.dir, fileAlerts)
	seal := func(w alertsWire) {
		b := mustCBOR(t, w)
		ct := devicelayer.SealFile(s.sk, s.rec.Authority, fileAlerts, 0, b)
		must(t, os.WriteFile(path, ct, 0o600))
	}
	for name, bad := range map[string]func(){
		"tampered": func() {
			raw, err := os.ReadFile(path)
			must(t, err)
			raw[len(raw)-1] ^= 1
			must(t, os.WriteFile(path, raw, 0o600))
		},
		"too large": func() { must(t, os.WriteFile(path, make([]byte, alertsMaxBytes+1), 0o600)) },
		"not cbor": func() {
			ct := devicelayer.SealFile(s.sk, s.rec.Authority, fileAlerts, 0, []byte{0xff})
			must(t, os.WriteFile(path, ct, 0o600))
		},
		"version":      func() { seal(alertsWire{V: 2, Acked: []uint64{}, Events: []alertEvent{}}) },
		"below mark":   func() { seal(alertsWire{V: 1, Mark: 5, Acked: []uint64{4}, Events: []alertEvent{}}) },
		"twice":        func() { seal(alertsWire{V: 1, Mark: 1, Acked: []uint64{3, 3}, Events: []alertEvent{}}) },
		"many acked":   func() { seal(alertsWire{V: 1, Acked: make([]uint64, maxAcked+1), Events: []alertEvent{}}) },
		"many events":  func() { seal(alertsWire{V: 1, Acked: []uint64{}, Events: make([]alertEvent, maxAlertEvents+1)}) },
		"unreadable":   func() { must(t, os.Remove(path)); must(t, os.Mkdir(path, 0o700)) },
		"missing file": func() { must(t, os.Remove(path)) },
	} {
		if p := alertsOf(t, x, alertAccountChange); len(p) > 0 {
			must(t, x.b.ResolveAlert(p[0].ID, decisionAcknowledge)) // writes a good file
		}
		bad()
		s.loadAlerts()
		if got := alertsOf(t, x, alertAccountChange); len(got) != 1 {
			t.Fatalf("%s: alerts %+v", name, got)
		}
		_ = os.RemoveAll(path)
	}
	// A valid file with acknowledged entries above the mark keeps them.
	_ = os.RemoveAll(path)
	g := s.pendingChanges()[0]
	seal(alertsWire{V: 1, Mark: g[0].seq, Acked: []uint64{g[0].seq, g[1].seq}, Events: []alertEvent{}})
	s.loadAlerts()
	if got := alertsOf(t, x, alertAccountChange); len(got) != 1 || len(got[0].Changes) != 6 {
		t.Fatalf("alerts %+v", got)
	}
	must(t, os.Remove(path))
	must(t, os.Mkdir(path, 0o700)) // cannot be written
	if err := x.b.ResolveAlert(alertsOf(t, x, alertAccountChange)[0].ID, decisionAcknowledge); err == nil {
		t.Fatal("acknowledged over a directory")
	}
}

// TestAlertsUnseen (07 XC-4): a device whose gossip is not seen is a condition: it cannot be acknowledged and ends
// when the device's gossip arrives.
func TestAlertsUnseen(t *testing.T) {
	w, x := paired(t)
	a := alertsOf(t, x, alertDeviceUnseen)
	if len(a) != 1 || a[0].Name != "phone" || a[0].Decision != nil {
		t.Fatalf("alerts %+v", a)
	}
	wantCode(t, x.b.ResolveAlert(a[0].ID, decisionAcknowledge), CodeInvalid)
	_, err := w.phone.eng.PublishGossip(w.ctx, w.phone.d.AK(), w.phone.d.AKEpoch())
	must(t, err)
	_, err = x.b.SyncNow()
	must(t, err)
	if a := alertsOf(t, x, alertDeviceUnseen); len(a) != 0 {
		t.Fatalf("alerts after the gossip %+v", a)
	}
	w.clock.advance(8 * 24 * time.Hour)
	must(t, x.b.Unlock()) // the idle lock fired
	if a := alertsOf(t, x, alertDeviceUnseen); len(a) != 1 {
		t.Fatalf("alerts after 8 days %+v", a)
	}
}

// TestTransparency (20 §5, OI-203): the status scans the tree, the own log is logged exactly; witnesses are
// configured with bounds; a configured witness that never co-signed is stale and leaves the own log unwitnessed.
func TestTransparency(t *testing.T) {
	w, x := paired(t)
	v, err := x.b.GetTransparency()
	must(t, err)
	if !v.On || v.Size == 0 || v.Own != "exact" || v.Alarm != nil || v.Problem != nil || v.Threshold != 0 ||
		len(v.Witnesses) != 0 || len(v.Conflicts) != 0 {
		t.Fatalf("view %+v", v)
	}
	wit, classical := memserver.NewCosigner("w1", false), memserver.NewCosigner("w2", true)
	keys := wit.Keys()
	for _, bad := range []struct {
		keys []string
		k    int
	}{{[]string{"zz"}, 1}, {[]string{"w1+00000000+AA=="}, 1}, {keys, 2}, {keys, -1}, {keys, 0},
		{append(keys, keys[0]), 1}} {
		wantCode(t, x.b.SetWitnesses(bad.keys, bad.k), CodeInvalid)
	}
	must(t, x.b.SetWitnesses([]string{keys[0], classical.Keys()[0], keys[1]}, 1))
	v, err = x.b.GetTransparency()
	must(t, err)
	if len(v.Witnesses) != 2 || !slices.Equal(v.Witnesses[0].Keys, keys) || !v.Witnesses[0].PostQuantum || v.Witnesses[1].PostQuantum || v.PQLow {
		t.Fatalf("view %+v", v)
	}
	must(t, x.b.SetWitnesses(keys, 1))
	v, err = x.b.GetTransparency()
	must(t, err)
	if v.Threshold != 1 || len(v.Witnesses) != 1 || v.Witnesses[0].Name != "w1" || v.Witnesses[0].Invalid || !v.Witnesses[0].Stale ||
		v.Own != "unwitnessed" {
		t.Fatalf("view %+v", v)
	}
	a := alertsOf(t, x, alertWitnessStale)
	if len(a) != 1 || a[0].Decision != nil || a[0].Name != "w1" {
		t.Fatalf("alerts %+v", a)
	}
	// The server relays a record without the ML-DSA-44 line that this device requires.
	rec := memserver.NewCosigner("w1", true).Record(w.srv.LogNote(v.Size, tlog.Hash{}), 1)
	w.net.treeTamper = func(h tlog.Served) tlog.Served { h.Records = []tlog.Record{rec}; return h }
	v, err = x.b.GetTransparency()
	must(t, err)
	if !v.Witnesses[0].Invalid || v.Alarm != nil {
		t.Fatalf("view %+v", v)
	}
	w.net.treeTamper = nil
	must(t, x.b.SetWitnesses(nil, 0))
	if a := alertsOf(t, x, alertWitnessStale); len(a) != 0 {
		t.Fatalf("alerts %+v", a)
	}
	// A post-quantum minimum below the default, set elsewhere, stays and is shown.
	_, err = on(x.b, func(_ context.Context, s *session) (struct{}, error) {
		return struct{}{}, s.eng.SetWitnesses([]tlog.Cosigner{wit.Cosigner}, 1, new(uint64(0)))
	})
	must(t, err)
	must(t, x.b.SetWitnesses(keys, 1))
	v, err = x.b.GetTransparency()
	must(t, err)
	if !v.PQLow {
		t.Fatalf("view %+v", v)
	}
	must(t, x.b.SetWitnesses(nil, 0))
	// The server moves to another generation: a problem of the scan until the user confirms the announced one (20 CL-1).
	wantCode(t, x.b.ConfirmGeneration(-1), CodeInvalid)
	wantCode(t, x.b.ConfirmGeneration(2), CodeGeneration)
	w.srv.SetTransparency("vault.example.org/symbolon-tlog/2")
	v, err = x.b.GetTransparency()
	must(t, err)
	if v.Problem == nil || *v.Problem != string(CodeGeneration) || v.Generation != 1 {
		t.Fatalf("view %+v", v)
	}
	must(t, x.b.ConfirmGeneration(2))
	v, err = x.b.GetTransparency()
	must(t, err)
	if v.Problem != nil || v.Generation != 2 || v.Own != "exact" {
		t.Fatalf("view %+v", v)
	}
	must(t, x.b.Lock())
	_, err = x.b.GetTransparency()
	wantCode(t, err, CodeLocked)
	wantCode(t, x.b.SetWitnesses(nil, 0), CodeLocked)
}

// TestTransparencyAlarm (20 TL-7): a server that shows a smaller tree raises an alarm that stands on every call;
// only the user's acceptance resolves it, after which the tree is scanned again: while the server still lies, the
// alarm stays. A local session shows the persisted alarm and cannot accept it.
func TestTransparencyAlarm(t *testing.T) {
	w, x := paired(t)
	_, err := x.b.GetTransparency()
	must(t, err)
	w.net.treeTamper = func(h tlog.Served) tlog.Served { h.Size = 1; return h } // the server shows a smaller tree
	v, err := x.b.GetTransparency()
	must(t, err)
	if v.Alarm == nil || v.Alarm.Kind != sync.AlarmRollback || v.Alarm.Evidence || v.Problem != nil || v.Own != "contradicted" {
		t.Fatalf("view %+v", v)
	}
	_, err = x.b.SaveTransparencyEvidence() // it proves nothing to others
	wantCode(t, err, CodeNotFound)
	a := alertsOf(t, x, alertTlogAlarm)
	if len(a) != 1 || a[0].Severity != severityAlarm || a[0].Detail != sync.AlarmRollback || a[0].Decision == nil {
		t.Fatalf("alerts %+v", a)
	}
	all, err := x.b.GetAlerts()
	must(t, err)
	if all[0].Kind != alertTlogAlarm {
		t.Fatalf("the alarm is not first: %+v", all)
	}
	o, err := x.b.GetOverview()
	must(t, err)
	if !o.Alarm {
		t.Fatalf("overview %+v", o)
	}
	wantCode(t, x.b.ResolveAlert(alertTlogAlarm, decisionAcknowledge), CodeInvalid)
	if err := x.b.ResolveAlert(alertTlogAlarm, decisionAccept); err == nil {
		t.Fatal("accepted while the server still lies")
	}
	if a := alertsOf(t, x, alertTlogAlarm); len(a) != 1 {
		t.Fatalf("the alarm is hidden: %+v", a)
	}

	// The app reads its own copy while the server is down: the alarm is shown and cannot be accepted.
	w.net.treeTamper = nil
	must(t, x.b.Lock())
	w.net.down = client.ErrUnavailable
	must(t, x.b.Unlock())
	v, err = x.b.GetTransparency()
	must(t, err)
	if v.On || v.Alarm == nil || v.Own != "unknown" {
		t.Fatalf("local view %+v", v)
	}
	wantCode(t, x.b.ResolveAlert(alertTlogAlarm, decisionAccept), CodeUnavailable)
	wantCode(t, x.b.SetWitnesses(nil, 0), CodeUnavailable)
	wantCode(t, x.b.ConfirmGeneration(2), CodeUnavailable)

	// Online again: the acceptance scans the tree from the first leaf and the alarm is gone.
	w.net.down = nil
	_, err = x.b.SyncNow()
	must(t, err)
	must(t, x.b.ResolveAlert(alertTlogAlarm, decisionAccept))
	v, err = x.b.GetTransparency()
	must(t, err)
	if v.Alarm != nil || v.Own != "exact" {
		t.Fatalf("view after the acceptance %+v", v)
	}
}

// TestTransparencyProblem: a scan that fails without an alarm is reported in the view, not as an alert.
func TestTransparencyProblem(t *testing.T) {
	w, x := paired(t)
	w.net.down = errInjected
	v, err := x.b.GetTransparency()
	must(t, err)
	if v.Problem == nil || *v.Problem != string(CodeUnknown) || v.Alarm != nil {
		t.Fatalf("view %+v", v)
	}
	w.net.down = nil
}

// accessWorld is a paired app whose account owns an org vault with a break-glass setup for bob, an org member.
func accessWorld(t *testing.T, wait uint64) (*world, *desk, *other, logs.ID) {
	w := newWorld(t)
	ph, ctx := w.phone, w.ctx
	ref, err := ph.eng.CreateOrg(ctx, ph.d)
	must(t, err)
	bob := w.account("bob", "bob-phone")
	inv, err := ph.eng.Invite(ctx, ref.Org)
	must(t, err)
	must(t, bob.eng.JoinOrg(ctx, inv))
	_, err = ph.eng.SyncOrg(ctx, ref.Org)
	must(t, err)
	must(t, ph.eng.AddMember(ctx, ph.d, ref.Org, bob.acct()))
	v, err := ph.eng.CreateVault(ctx, ph.d, logs.VaultShared, &ref.Org)
	must(t, err)
	must(t, ph.eng.SetupBreakGlass(ctx, ph.d, v, bob.acct(), logs.RoleRead, wait, 900))
	ph.record(devicelayer.TagContact, "Bob", devicelayer.LabelAccount, bob.acct().String())
	x := w.desk()
	x.pair()
	return w, x, bob, v
}

// request files an access request of bob.
func (o *other) request(t *testing.T, v logs.ID, mode, reason string) {
	t.Helper()
	_, err := o.eng.RequestAccess(o.w.ctx, o.d, o.w.srv.Session(o.acct()), access.Params{Vault: v, Mode: mode,
		Role: logs.RoleRead, Reason: reason})
	must(t, err)
}

// TestAccessFollowups (15 TG-6, BG-5, BG-6; OI-151): the app's sync shows an open break-glass request as an alarm,
// releases it after the waiting period on its own clock and tells the user, revokes the grant when it expired, and
// keeps both events until the user acknowledges them.
func TestAccessFollowups(t *testing.T) {
	w, x, bob, v := accessWorld(t, 600)
	bob.request(t, v, access.ModeBreakGlass, "pager\u202e duty")
	_, err := x.b.SyncNow()
	must(t, err)
	a := alertsOf(t, x, alertBreakGlass)
	if len(a) != 1 || a[0].Severity != severityAlarm || a[0].Name != uncompared("Bob", bob.acct()) || a[0].Until == nil ||
		a[0].Detail != `pager\u202e duty` || a[0].Vault == nil || a[0].Decision != nil {
		t.Fatalf("alerts %+v", a)
	}
	o, err := x.b.GetOverview()
	must(t, err)
	if !o.Alarm {
		t.Fatalf("overview %+v", o)
	}
	w.clock.advance(601 * time.Second)
	must(t, x.b.Unlock()) // the idle lock fired; the unlock syncs
	must(t, err)
	if a := alertsOf(t, x, alertBreakGlass); len(a) != 0 {
		t.Fatalf("request after the release %+v", a)
	}
	rel := alertsOf(t, x, alertReleased)
	if len(rel) != 1 || rel[0].Name != "Bob" || rel[0].Until == nil || rel[0].Decision == nil {
		t.Fatalf("release %+v", rel)
	}
	if p, ok := x.app.s.eng.VaultLog(v).Principal(bob.acct()); !ok || p.Until == 0 {
		t.Fatal("no temporary grant")
	}
	w.clock.advance(901 * time.Second)
	must(t, x.b.Unlock())
	exp := alertsOf(t, x, alertGrantExpired)
	if len(exp) != 1 || exp[0].Severity != severityInfo || exp[0].Name != "Bob" {
		t.Fatalf("expiry %+v", exp)
	}
	// Both events stay across a lock until acknowledged.
	must(t, x.b.Lock())
	must(t, x.b.Unlock())
	must(t, x.b.ResolveAlert(rel[0].ID, decisionAcknowledge))
	wantCode(t, x.b.ResolveAlert(rel[0].ID, decisionAcknowledge), CodeNotFound)
	must(t, x.b.ResolveAlert(exp[0].ID, decisionAcknowledge))
	if a := alertsOf(t, x, alertReleased); len(a) != 0 {
		t.Fatalf("alerts %+v", a)
	}
}

// TestAccessFollowupFailures: a request of normal mode is a note; a listing that fails is a warning until a sync
// succeeds; an unconfirmed device runs no follow-ups.
func TestAccessFollowupFailures(t *testing.T) {
	w, x, bob, v := accessWorld(t, 600)
	bob.request(t, v, access.ModeRequest, "audit")
	_, err := x.b.SyncNow()
	must(t, err)
	a := alertsOf(t, x, alertAccessRequest)
	if len(a) != 1 || a[0].Severity != severityInfo || a[0].Detail != "audit" || a[0].Until != nil {
		t.Fatalf("alerts %+v", a)
	}
	w.net.accessErr = errInjected
	_, err = x.b.SyncNow()
	must(t, err)
	f := alertsOf(t, x, alertFollowupError)
	if len(f) != 1 || f[0].Detail != string(CodeUnknown) || f[0].Decision != nil {
		t.Fatalf("alerts %+v", f)
	}
	w.net.accessErr = nil
	_, err = x.b.SyncNow()
	must(t, err)
	if f := alertsOf(t, x, alertFollowupError); len(f) != 0 {
		t.Fatalf("alerts %+v", f)
	}
	unconfirm(t, x)
	_, err = x.b.SyncNow()
	must(t, err)
	if a := alertsOf(t, x, alertAccessRequest); len(a) != 0 {
		t.Fatalf("an unconfirmed device ran the follow-ups: %+v", a)
	}
}

// TestAlertEvents: past maxAlertEvents the oldest event goes; an event file that cannot be written fails the sync.
func TestAlertEvents(t *testing.T) {
	_, x := paired(t)
	s := x.app.s
	for i := range maxAlertEvents + 1 {
		s.addEvent(alertEvent{Kind: alertGrantExpired, At: uint64(i + 1)})
	}
	if len(s.alerts.w.Events) != maxAlertEvents || s.alerts.w.Events[0].At != 2 {
		t.Fatalf("events %+v", s.alerts.w.Events[:1])
	}
	path := filepath.Join(x.dir, fileAlerts)
	must(t, os.Mkdir(path, 0o700))
	v := logs.NewID()
	if err := s.recordFollowups(nil); err != nil {
		t.Fatal(err)
	}
	err := s.recordFollowups([]devicelayer.AccessResult{{Vault: v, Expired: []logs.ID{v}}})
	if err == nil {
		t.Fatal("events stored over a directory")
	}
	found := false
	for _, a := range s.alertList() {
		found = found || strings.HasPrefix(a.ID, "event:")
	}
	if !found {
		t.Fatal("no event alert")
	}
}

// TestAlertOrgInvited (OI-338, 05 SH-3): an org that the account was removed from and is invited to again is an alert until
// an admin admits the account. The sync itself is no failure.
func TestAlertOrgInvited(t *testing.T) {
	f := newFamily(t)
	ph, ctx := f.phone, f.ctx
	org := ph.eng.State().Orgs[0].Org.Org
	ph.recordOrg("Familie", org)
	x := f.desk()
	x.pair()
	_, err := f.bob.eng.RemoveMember(ctx, f.bob.d, org, ph.acct())
	must(t, err)
	inv, err := f.bob.eng.Invite(ctx, org)
	must(t, err)
	must(t, ph.eng.JoinOrg(ctx, inv))
	st, err := x.b.SyncNow()
	must(t, err)
	if a := alertsOf(t, x, alertOrgInvited); len(a) != 1 || a[0].Name != "Familie" || a[0].Decision != nil || st.Problem != nil {
		t.Fatalf("alerts %+v, sync %+v", a, st)
	}
	must(t, f.bob.eng.AddMember(ctx, f.bob.d, org, ph.acct()))
	_, err = x.b.SyncNow()
	must(t, err)
	if a := alertsOf(t, x, alertOrgInvited); len(a) != 0 {
		t.Fatalf("after the admission: %+v", a)
	}
}

// TestSaveTransparencyEvidence (20 CL-5): the proof of a split goes into a file of the user's choice; without one there is
// nothing to save.
func TestSaveTransparencyEvidence(t *testing.T) {
	w, x := paired(t)
	x.dt.savePath = filepath.Join(t.TempDir(), "beweis.json")
	_, err := x.b.SaveTransparencyEvidence()
	wantCode(t, err, CodeNotFound)
	w.net.treeTamper = func(h tlog.Served) tlog.Served {
		h.Root = tlog.Hash{1}
		h.Checkpoint = w.srv.LogNote(h.Size, h.Root).Encode()
		return h
	}
	v, err := x.b.GetTransparency()
	must(t, err)
	if v.Alarm == nil || v.Alarm.Kind != sync.AlarmSplit || !v.Alarm.Evidence {
		t.Fatalf("alarm %+v", v.Alarm)
	}
	saved, err := x.b.SaveTransparencyEvidence()
	must(t, err)
	data, err := os.ReadFile(x.dt.savePath)
	must(t, err)
	var got struct {
		Small, Large string
		Key          string `json:"log_key"`
	}
	must(t, json.Unmarshal(data, &got))
	if !saved || got.Key == "" || got.Small == "" || got.Small == got.Large {
		t.Fatalf("evidence %+v", got)
	}
	path := x.dt.savePath
	x.dt.savePath = ""
	if saved, err := x.b.SaveTransparencyEvidence(); saved || err != nil {
		t.Fatalf("cancelled: %v %v", saved, err)
	}
	// Accepted while the dialog is open: there is nothing to prove any more, and no empty file says otherwise.
	must(t, os.Remove(path))
	x.dt.savePath, w.net.treeTamper = path, nil
	x.dt.onSave = func() { must(t, x.b.ResolveAlert(alertTlogAlarm, decisionAccept)) }
	_, err = x.b.SaveTransparencyEvidence()
	wantCode(t, err, CodeNotFound)
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a file without a proof: %v", err)
	}
	x.app.Lock()
	_, err = x.b.SaveTransparencyEvidence()
	wantCode(t, err, CodeLocked)
}

// TestSecurityHistory (17 AL-11): the history holds what is worth knowing, and names who did what has no subject of its own.
func TestSecurityHistory(t *testing.T) {
	w, x := paired(t)
	must(t, second(w.phone.eng.SyncAccount(w.ctx)))
	out, err := w.phone.d.Rotate(logs.ReasonScheduled, w.phone.eng.VaultLog(w.phone.personal()))
	must(t, err)
	must(t, w.phone.eng.Publish(w.ctx, out))
	must(t, second(x.b.SyncNow()))
	s := x.app.s
	h := s.securityHistory()
	if len(h) == 0 || h[0].Kind != logs.TypeRotate || h[0].Subject != "phone" {
		t.Fatalf("history %+v", h)
	}
	l := s.d.Log()
	if all, some := logChanges(l, 0), logChanges(l, 0, logs.TypeRotate); uint64(len(all)) != l.Len() || len(some) != 1 {
		t.Fatalf("%d of %d entries, %d rotations", len(all), l.Len(), len(some))
	}
}
