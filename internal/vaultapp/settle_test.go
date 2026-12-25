package vaultapp

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/WayneNani/symbolon/core/importer"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness"
)

// removeOnly revokes principal in vault v without a rotation, as a client that broke off between the two entries.
func (o *other) removeOnly(v, principal logs.ID) {
	o.w.t.Helper()
	o.appends(v, logs.TypeRevoke, logs.RevokeBody{Principal: principal, Head: o.end(v)})
}

// end returns the end of the head chain of v, which an entry that removes somebody names (03 VL-11).
func (o *other) end(v logs.ID) logs.HeadBinding {
	return harness.EndOf(o.w.srv.Heads(v), logs.NoHead())
}

// demotes takes the right to write in vault v from an account.
func (o *other) demotes(v, principal logs.ID) {
	o.w.t.Helper()
	o.appends(v, logs.TypeSetRole, logs.VaultSetRoleBody{Principal: principal, Role: logs.RoleRead, Head: o.end(v)})
}

func (o *other) appends(v logs.ID, typ string, body any) {
	t := o.w.t
	t.Helper()
	_, err := o.eng.SyncVault(o.w.ctx, v)
	must(t, err)
	l := o.eng.VaultLog(v)
	last, _ := l.Entry(l.Len() - 1)
	h := last.Hash()
	d := logs.Draft{Log: last.Log, Seq: l.Len(), Prev: &h, Type: typ, Body: body,
		Signers: []logs.Signer{{Account: o.acct(), Ref: o.d.Log().Head()}}}
	if org := l.Owner().Org; org != nil {
		ol, _ := o.eng.Org(org.Org) // synced with the vault
		ref := ol.Head()
		d.OrgRef = &ref
	}
	en, err := logs.NewEntry(d)
	must(t, err)
	must(t, o.eng.AppendVault(o.w.ctx, v, []*logs.Entry{en.Sign(o.d.Identity())}))
}

func rotationPending(x *desk, v logs.ID) bool {
	pending, _ := x.app.s.eng.OwesRotation(v)
	return pending
}

// TestRotationCompletedBySync (05 RV-7): the app of a vault admin completes a rotation that another device left out.
// While it cannot, the vault is marked in the notification area and takes no new items.
func TestRotationCompletedBySync(t *testing.T) {
	w, x, bob, v := accessWorld(t, 600)
	must(t, w.phone.eng.Grant(w.ctx, w.phone.d, v, []sync.Share{{Account: bob.acct(), Role: logs.RoleWrite}}))
	w.phone.removeOnly(v, bob.acct())
	w.net.appendFailAt = w.net.appends + 1
	_, err := x.b.SyncNow()
	must(t, err)
	a := alertsOf(t, x, alertRotationOpen)
	if len(a) != 1 || a[0].Severity != severityWarning || a[0].Vault == nil || a[0].Decision != nil {
		t.Fatalf("alerts %+v", a)
	}
	w.net.appendFailAt = w.net.appends + 1
	if _, err := x.b.CreateItem(v.String(), ItemDraft{Type: "note", Title: "zu früh"}); err == nil {
		t.Fatal("an item was written under the old key")
	}
	_, err = x.b.SyncNow()
	must(t, err)
	if a := alertsOf(t, x, alertRotationOpen); len(a) != 0 || rotationPending(x, v) {
		t.Fatalf("not completed: %+v", a)
	}
	if e := x.app.s.eng.VaultLog(v).Epoch(); e != 1 {
		t.Fatalf("epoch %d", e)
	}
	_, err = x.b.CreateItem(v.String(), ItemDraft{Type: "note", Title: "jetzt"})
	must(t, err)
	x.app.s.alerts.settle = []settleFailure{{vault: v, err: sync.ErrRateLimited}} // another step failed
	if f := alertsOf(t, x, alertFollowupError); len(f) != 1 || f[0].Detail != string(CodeQuota) {
		t.Fatalf("alerts %+v", f)
	}
}

// TestRotationOfAnotherAdmin (05 RV-7): a member who only writes is told that the rotation is missing, and may write.
func TestRotationOfAnotherAdmin(t *testing.T) {
	f := newFamily(t)
	carol := f.account("carol", "carol-phone")
	orgs := f.bob.eng.State().Orgs
	inv, err := f.bob.eng.Invite(f.ctx, orgs[0].Org.Org)
	must(t, err)
	must(t, carol.eng.JoinOrg(f.ctx, inv))
	_, err = f.bob.eng.SyncOrg(f.ctx, orgs[0].Org.Org)
	must(t, err)
	must(t, f.bob.eng.AddMember(f.ctx, f.bob.d, orgs[0].Org.Org, carol.acct()))
	must(t, f.bob.eng.Grant(f.ctx, f.bob.d, f.shared, []sync.Share{{Account: carol.acct(), Role: logs.RoleRead}}))
	f.bob.removeOnly(f.shared, carol.acct())
	x := f.desk()
	x.pair()
	if a := alertsOf(t, x, alertRotationOpen); len(a) != 1 {
		t.Fatalf("alerts %+v", a)
	}
	_, err = x.b.CreateItem(f.shared.String(), ItemDraft{Type: "note", Title: "trotzdem"})
	must(t, err)
	must(t, f.bob.eng.RotateVault(f.ctx, f.bob.d, f.shared))
	_, err = x.b.SyncNow()
	must(t, err)
	if a := alertsOf(t, x, alertRotationOpen); len(a) != 0 {
		t.Fatalf("alerts %+v", a)
	}
	head, _ := x.app.s.eng.VaultState(f.shared).Head()
	bs := x.app.s.eng.VaultLog(f.shared).Barriers()
	if want := logs.BindHead(logs.HeadRef{Seq: head.Seq, Hash: logs.Hash(head.Hash)}); bs[len(bs)-1].Head != want {
		t.Fatalf("the rotation names %+v, the last head is %+v (04 HD-12)", bs[len(bs)-1].Head, want)
	}
}

// TestImportNeedsRotation (05 RV-7): an import writes nothing under the old key either.
func TestImportNeedsRotation(t *testing.T) {
	w, x, bob, v := accessWorld(t, 600)
	must(t, w.phone.eng.Grant(w.ctx, w.phone.d, v, []sync.Share{{Account: bob.acct(), Role: logs.RoleWrite}}))
	w.phone.removeOnly(v, bob.acct())
	s := x.app.s
	must(t, s.layer().SyncVault(w.ctx, v))
	w.net.appendFailAt = w.net.appends + 1
	list := []importer.Item{{Plain: &items.Plain{Type: items.TypeNote, Title: "a"}}}
	if err := s.layer().WriteImport(w.ctx, s.conn, v, list, 1); err == nil {
		t.Fatalf("batch: %v", err)
	}
	must(t, s.layer().WriteImport(w.ctx, s.conn, v, list, 1))
	if s.eng.VaultLog(v).Epoch() != 1 {
		t.Fatal("no rotation before the import")
	}
}

// TestKeyConflicts (07 HO-2): a key another own device knows differently is an alarm until it is acknowledged.
func TestKeyConflicts(t *testing.T) {
	_, x := paired(t)
	s := x.app.s
	must(t, s.keyConflicts(nil))
	if a := alertsOf(t, x, alertKeyConflict); len(a) != 0 {
		t.Fatalf("alerts %+v", a)
	}
	must(t, s.keyConflicts([]logs.ID{{1}, {2}}))
	a := alertsOf(t, x, alertKeyConflict)
	if len(a) != 2 || a[0].Severity != severityAlarm || a[0].Decision == nil {
		t.Fatalf("alerts %+v", a)
	}
	must(t, x.b.ResolveAlert(a[0].ID, decisionAcknowledge))
	if a := alertsOf(t, x, alertKeyConflict); len(a) != 1 {
		t.Fatalf("alerts %+v", a)
	}
	path := filepath.Join(x.dir, fileAlerts)
	must(t, os.Remove(path))
	must(t, os.Mkdir(path, 0o700))
	if s.keyConflicts([]logs.ID{{3}}) == nil {
		t.Fatal("alerts stored over a directory")
	}
}
