package vaultapp

import (
	"testing"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// secretsWorld is a paired app with a secrets vault in the directory and an org record, as the CLI creates them.
func secretsWorld(t *testing.T) (*world, *desk, logs.ID) {
	w := newWorld(t)
	ph, ctx := w.phone, w.ctx
	v, err := ph.eng.CreateVault(ctx, ph.d, logs.VaultSecrets, nil)
	must(t, err)
	ph.put(v, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "db"})
	ph.record(dirTag, "homelab", dirLabel, v.String())
	ref, err := ph.eng.CreateOrg(ctx, ph.d)
	must(t, err)
	ph.record(orgTag, "Team", orgLabel, ref.Org.String())
	ph.record(orgTag, "kaputt", orgLabel, "zz")
	x := w.desk()
	x.pair()
	return w, x, v
}

// TestRemoveDevice (05 §6, RV-5, AN-2; OI-73): the app removes another device after showing what happens: the
// account rotates, the removed device is revoked at the server, the vaults are re-keyed and the items stay usable.
func TestRemoveDevice(t *testing.T) {
	w, x, _ := secretsWorld(t)
	phone := w.phone.d.Authority().String()
	p, err := x.b.GetRemovalPlan(phone)
	must(t, err)
	if p.Name != "phone" || p.Kind != "device" || p.Orgs != 1 || p.Items == 0 || len(p.Vaults) != 1 ||
		p.Vaults[0].Name != "homelab" || p.Vaults[0].Action != "rotate" {
		t.Fatalf("plan %+v", p)
	}
	self := x.app.s.d.Authority().String()
	for id, c := range map[string]Code{self: CodeInvalid, "zz": CodeNotFound, logs.NewID().String(): CodeNotFound} {
		_, err := x.b.GetRemovalPlan(id)
		wantCode(t, err, c)
		wantCode(t, x.b.RemoveDevice(id), c)
	}
	must(t, x.b.RemoveDevice(phone))
	if len(w.net.revoked) != 1 || w.net.revoked[0] != w.phone.d.Authority() {
		t.Fatalf("revoked %v", w.net.revoked)
	}
	if x.app.s.d.AKEpoch() != 1 {
		t.Fatalf("epoch %d", x.app.s.d.AKEpoch())
	}
	wantCode(t, x.b.RemoveDevice(phone), CodeNotFound) // removed already
	st, err := x.b.SyncNow()
	must(t, err)
	if st.Problem != nil || len(st.FailedVaults) != 0 {
		t.Fatalf("sync after the removal %+v", st)
	}
	list, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}, Filter: "all"})
	must(t, err)
	if len(list) == 0 {
		t.Fatal("no items after the removal")
	}
	r, err := x.b.GetSecurityReport()
	must(t, err)
	if len(r.Devices) != 1 {
		t.Fatalf("devices %+v", r.Devices)
	}
	// The app opens again after a lock (the new keys are in the device record).
	if err := x.b.Lock(); err != nil {
		t.Fatal(err)
	}
	must(t, x.b.Unlock())
}

// TestRemoveDeviceRevocationPending (RV-5): a revocation that fails after the upload is retried by the next sync, and
// the re-anchoring is done.
func TestRemoveDeviceRevocationPending(t *testing.T) {
	w, x, v := secretsWorld(t)
	w.net.revokeErr = errInjected
	wantCode(t, x.b.RemoveDevice(w.phone.d.Authority().String()), CodeUnknown)
	if len(w.net.revoked) != 0 {
		t.Fatal("revoked despite the failure")
	}
	w.net.revokeErr = nil
	_, err := x.b.SyncNow()
	must(t, err)
	if len(w.net.revoked) != 1 {
		t.Fatalf("revoked %v", w.net.revoked)
	}
	if err := x.app.s.eng.VaultLog(v).Pending(); err != nil {
		t.Fatalf("vault not re-anchored: %v", err)
	}
}

// TestRemoveDeviceJournal (RB-4): an upload that breaks off after the rotate entry reached the server locks the app;
// the next unlock restores the new keys from the journal, uploads the rest and re-anchors.
func TestRemoveDeviceJournal(t *testing.T) {
	w, x, v := secretsWorld(t)
	w.net.appends, w.net.appendFailAt = 0, 3 // the removal and the rotate reach the server, the personal vault's not
	wantCode(t, x.b.RemoveDevice(w.phone.d.Authority().String()), CodeUnavailable)
	if x.app.LockState() != Locked || x.lockEvents()[len(x.lockEvents())-1] != Locked {
		t.Fatal("not locked after a broken upload")
	}
	if j, _ := devicelayer.LoadJournal(x.app.files()); j == nil {
		t.Fatal("no journal")
	}
	w.net.appendFailAt = 0
	must(t, x.b.Unlock())
	if j, _ := devicelayer.LoadJournal(x.app.files()); j != nil {
		t.Fatal("journal left")
	}
	if x.app.s.d.AKEpoch() != 1 || x.app.s.reanchor {
		t.Fatalf("epoch %d, re-anchoring pending %v", x.app.s.d.AKEpoch(), x.app.s.reanchor)
	}
	if err := x.app.s.eng.VaultLog(v).Pending(); err != nil {
		t.Fatalf("vault not re-anchored: %v", err)
	}
	st, err := x.b.SyncNow()
	must(t, err)
	if st.Problem != nil {
		t.Fatalf("sync %+v", st)
	}
}

// TestRemoveDeviceFailures: an unconfirmed device removes nothing; a journal that does not decode stops the unlock;
// a re-anchoring that fails is retried by the next sync.
func TestRemoveDeviceFailures(t *testing.T) {
	w, x, _ := secretsWorld(t)
	phone := w.phone.d.Authority().String()
	unconfirm(t, x)
	wantCode(t, x.b.RemoveDevice(phone), CodeInvalid)
	if err := x.b.Lock(); err != nil {
		t.Fatal(err)
	}
	must(t, x.app.files().Save(devicelayer.FileJournal, []byte{0xff}))
	if err := x.b.Unlock(); err == nil {
		t.Fatal("unlocked with a journal that does not decode")
	}
	must(t, x.app.files().Save(devicelayer.FileJournal, []byte{}))
	must(t, x.b.Unlock())
	w.net.hideLog = logs.ID{} // nothing hidden
	x.app.mu.Lock()
	x.app.s.reanchor = true
	x.app.mu.Unlock()
	w.net.down = errInjected
	_, err := x.b.SyncNow()
	must(t, err)
	w.net.down = nil
	if !x.app.s.reanchor {
		t.Fatal("re-anchoring dropped after a failed sync")
	}
	_, err = x.b.SyncNow()
	must(t, err)
	if x.app.s.reanchor {
		t.Fatal("re-anchoring not done")
	}
	if err := x.b.Lock(); err != nil {
		t.Fatal(err)
	}
	_, err = x.b.GetRemovalPlan(phone)
	wantCode(t, err, CodeLocked)
}

// TestAnchorsFoundLater (03 AN-2, RV-2a; OI-73): a rotation whose re-anchoring never ran leaves the org log and the
// secrets vault waiting for the own anchor; the next unlock's sync anchors the org log first, then the vault, and
// every vault is usable again. A read-only device would leave them waiting.
func TestAnchorsFoundLater(t *testing.T) {
	w, x, v := secretsWorld(t)
	x.app.mu.Lock()
	s := x.app.s
	out, err := s.d.RemoveAndRotate(logs.ReasonRemoval, s.eng.VaultLog(s.personal()), w.phone.d.Authority())
	must(t, err)
	must(t, s.layer().RotateUpload(w.ctx, out, w.phone.d.Authority()))
	x.app.mu.Unlock()
	if err := x.b.Lock(); err != nil {
		t.Fatal(err)
	}
	must(t, x.b.Unlock())
	st, err := x.b.GetSyncStatus()
	must(t, err)
	if st.Problem != nil || len(st.FailedVaults) != 0 {
		t.Fatalf("sync %+v", st)
	}
	if err := x.app.s.eng.VaultLog(v).Pending(); err != nil {
		t.Fatalf("vault not anchored: %v", err)
	}
	for _, o := range x.app.s.anchorOrgs() {
		if _, err := x.app.s.eng.SyncOrg(w.ctx, o.ID); err != nil {
			t.Fatalf("org %s: %v", o.Name, err)
		}
	}
}
