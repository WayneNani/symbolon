package vaultapp

import (
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// secretsWorld is a paired app with a secrets vault in the directory and an org record, as the CLI creates them.
func secretsWorld(t *testing.T) (*world, *desk, logs.ID) {
	w := newWorld(t)
	ph, ctx := w.phone, w.ctx
	v, err := ph.eng.CreateVault(ctx, ph.d, logs.VaultSecrets, nil)
	must(t, err)
	ph.put(v, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "db"})
	ph.record(devicelayer.TagVault, "werkstatt", devicelayer.LabelVault, v.String())
	ref, err := ph.eng.CreateOrg(ctx, ph.d)
	must(t, err)
	ph.record(devicelayer.TagOrg, "Team", devicelayer.LabelOrg, ref.Org.String())
	ph.record(devicelayer.TagOrg, "kaputt", devicelayer.LabelOrg, "zz")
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
		p.Vaults[0].Name != "werkstatt" || p.Vaults[0].Action != "rotate" {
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

// TestRemoveDeviceSyncsFirst (05 §6 step 1, 03 AN-2): what the other device wrote since the last sync of the app is
// taken in before the rotation, so that it does not stop the re-anchoring of its vault.
func TestRemoveDeviceSyncsFirst(t *testing.T) {
	w, x, v := secretsWorld(t)
	w.phone.put(v, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "written meanwhile"})
	must(t, x.b.RemoveDevice(w.phone.d.Authority().String()))
	st, err := x.b.SyncNow()
	must(t, err)
	if st.Problem != nil || len(st.FailedVaults) != 0 {
		t.Fatalf("sync after the removal %+v", st)
	}
	if err := x.app.s.eng.VaultLog(v).Pending(); err != nil {
		t.Fatalf("vault not re-anchored: %v", err)
	}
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

// TestRemoveDeviceNotStored (04 SY-9): the server acknowledges the removal and does not keep it. The app says so and
// stays open; the device counts as active, and the removal works later, also after a new unlock (the journal).
func TestRemoveDeviceNotStored(t *testing.T) {
	w, x, _ := secretsWorld(t)
	phone := w.phone.d.Authority().String()
	w.net.dropAppends = true
	wantCode(t, x.b.RemoveDevice(phone), CodeNotStored)
	if x.app.LockState() != Unlocked || x.app.s.d.AKEpoch() != 0 || len(w.net.revoked) != 0 {
		t.Fatalf("state %v, epoch %d, revoked %v", x.app.LockState(), x.app.s.d.AKEpoch(), w.net.revoked)
	}
	w.net.dropAppends = false
	must(t, x.b.Lock())
	must(t, x.b.Unlock())
	if _, err := x.app.s.removable(phone); err != nil {
		t.Fatalf("the phone after the failed removal: %v", err)
	}
	must(t, x.b.RemoveDevice(phone))
	if x.app.s.d.AKEpoch() != 1 || len(w.net.revoked) != 1 {
		t.Fatalf("epoch %d, revoked %v", x.app.s.d.AKEpoch(), w.net.revoked)
	}
}

// TestRemoveDeviceOldServer (04 HD-12): at a server that cannot store the vault rotations that follow, the app says so,
// stays open and changes nothing; after the update of the server the removal works.
func TestRemoveDeviceOldServer(t *testing.T) {
	w, x, v := secretsWorld(t)
	phone := w.phone.d.Authority().String()
	w.net.oldServer = true
	wantCode(t, x.b.RemoveDevice(phone), CodeServerUpdate)
	if x.app.LockState() != Unlocked || x.app.s.d.AKEpoch() != 0 || x.app.s.reanchor || len(w.net.revoked) != 0 {
		t.Fatalf("state %v, epoch %d, revoked %v", x.app.LockState(), x.app.s.d.AKEpoch(), w.net.revoked)
	}
	_, err := x.b.CreateItem(v.String(), ItemDraft{Type: "note", Title: "weiter"})
	must(t, err)
	w.net.oldServer = false
	must(t, x.b.RemoveDevice(phone))
	if x.app.s.d.AKEpoch() != 1 || len(w.net.revoked) != 1 {
		t.Fatalf("epoch %d, revoked %v", x.app.s.d.AKEpoch(), w.net.revoked)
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
// every vault is usable again. The personal vault gets its empty head as well, for the devices that have not seen the
// heads before the rotation. A read-only device would leave them waiting.
func TestAnchorsFoundLater(t *testing.T) {
	w, x, v := secretsWorld(t)
	x.app.mu.Lock()
	s := x.app.s
	out, err := s.d.RemoveAndRotate(logs.ReasonRemoval, s.eng.VaultLog(s.personal()), w.phone.d.Authority())
	must(t, err)
	must(t, s.layer().RotateUpload(w.ctx, out, w.phone.d.Authority()))
	personal := s.personal()
	x.app.mu.Unlock()
	heads := len(w.srv.Heads(personal))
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
	if n := len(w.srv.Heads(personal)); n != heads+1 {
		t.Fatalf("%d heads of the personal vault, want %d", n, heads+1)
	}
	for _, o := range x.app.s.anchorOrgs() {
		if _, err := x.app.s.eng.SyncOrg(w.ctx, o.ID); err != nil {
			t.Fatalf("org %s: %v", o.Name, err)
		}
	}
}

// adminVault is a vault of bob that alice administers; with signed her phone has written an entry into its log.
func (f *family) adminVault(signed bool) logs.ID {
	f.t.Helper()
	v := f.bob.vault(nil, "Haus", sync.Share{Account: f.phone.acct(), Role: logs.RoleAdmin})
	if signed {
		_, err := f.phone.eng.LoadVaultKeys(f.ctx, f.phone.d, v)
		must(f.t, err)
		_, err = f.phone.eng.SyncVault(f.ctx, v)
		must(f.t, err)
		must(f.t, f.phone.eng.RotateVault(f.ctx, f.phone.d, v))
	}
	return v
}

// rotatedSince reports whether the server holds a rotate of vault v by the account's current identity, so that a key
// the account's removed device held opens nothing new.
func (x *desk) rotatedSince(v logs.ID) bool {
	x.w.t.Helper()
	raw, err := x.w.srv.Session(x.w.phone.acct()).GetLog(x.w.ctx, logs.LogID{Kind: logs.KindVault, ID: v}, 0)
	must(x.w.t, err)
	entries, err := logs.DecodeEntries(raw)
	must(x.w.t, err)
	kid := x.app.s.d.Log().Epoch().Identity.Kid()
	return slices.ContainsFunc(entries, func(e *logs.Entry) bool {
		return e.Type == logs.TypeRotate && slices.ContainsFunc(e.Sigs, func(s logs.SignerSig) bool { return s.Kid == kid })
	})
}

// TestSharedAnchorFoundLater (03 AN-2, 05 RV-2a): the re-anchoring after a rotation never ran, and a restart lost what
// the app knew of the shared vault: its log waits for the own anchor. The sync writes it, as the CLI's does.
func TestSharedAnchorFoundLater(t *testing.T) {
	f := newFamily(t)
	v := f.adminVault(true)
	x := f.desk()
	x.pair()
	x.app.mu.Lock()
	s := x.app.s
	out, err := s.d.RemoveAndRotate(logs.ReasonRemoval, s.eng.VaultLog(s.personal()), f.phone.d.Authority())
	must(t, err)
	must(t, s.layer().RotateUpload(f.ctx, out, f.phone.d.Authority()))
	x.app.mu.Unlock()
	must(t, x.b.Lock())
	must(t, x.b.Unlock())
	st, err := x.b.GetSyncStatus()
	must(t, err)
	if st.Problem != nil || len(st.FailedVaults) != 0 || !x.rotatedSince(v) {
		t.Fatalf("sync %+v, new key %v", st, x.rotatedSince(v))
	}
	if _, err := f.bob.eng.SyncVault(f.ctx, v); err != nil {
		t.Fatalf("the owner still waits: %v", err)
	}
}

// TestRemoveDeviceJournalShared (RB-4, 03 AN-2): the removal breaks off after the rotation reached the server. The next
// unlock finds the shared vault waiting for the own anchor and re-anchors it with the others.
func TestRemoveDeviceJournalShared(t *testing.T) {
	f := newFamily(t)
	v := f.adminVault(true)
	x := f.desk()
	x.pair()
	f.net.appends, f.net.appendFailAt = 0, 3 // the removal and the rotate reach the server
	wantCode(t, x.b.RemoveDevice(f.phone.d.Authority().String()), CodeUnavailable)
	f.net.appendFailAt = 0
	must(t, x.b.Unlock())
	if x.app.s.reanchor || !x.rotatedSince(v) {
		t.Fatalf("re-anchoring pending %v, new key %v", x.app.s.reanchor, x.rotatedSince(v))
	}
}

// TestRemoveDeviceUnsyncedVault (03 AN-2, 05 §6): a shared vault that cannot be read while a device is removed is part of
// the plan, does not stop the removal and is shown until its key is new; the next sync that reads it changes the key,
// also when the account never wrote into the vault's log.
func TestRemoveDeviceUnsyncedVault(t *testing.T) {
	for _, signed := range []bool{true, false} {
		f := newFamily(t)
		v := f.adminVault(signed)
		x := f.desk()
		x.pair()
		f.net.noLogs = []logs.ID{v, f.secrets}
		_, err := x.b.SyncNow()
		must(t, err)
		if a := alertsOf(t, x, alertRotationOpen); len(a) != 0 {
			t.Fatalf("alerts without a removal: %+v", a)
		}
		p, err := x.b.GetRemovalPlan(f.phone.d.Authority().String())
		must(t, err)
		for _, want := range []PlannedVault{{Name: v.String()[:8], Action: "rotate"}, {Name: "prod", Action: "rotate"}} {
			if !slices.Contains(p.Vaults, want) {
				t.Fatalf("plan %+v without %+v", p.Vaults, want)
			}
		}
		if len(p.Vaults) != 4 {
			t.Fatalf("plan %+v", p.Vaults)
		}
		must(t, x.b.RemoveDevice(f.phone.d.Authority().String()))
		if x.app.s.reanchor || x.rotatedSince(v) {
			t.Fatalf("re-anchoring pending %v, new key %v", x.app.s.reanchor, x.rotatedSince(v))
		}
		names := []string{}
		for _, a := range alertsOf(t, x, alertRotationOpen) {
			names = append(names, *a.Vault)
		}
		if slices.Sort(names); !slices.Equal(names, []string{v.String()[:8], "prod"}) {
			t.Fatalf("signed %v: alerts for %q", signed, names)
		}
		f.net.noLogs = nil
		_, err = x.b.SyncNow()
		must(t, err)
		if a := alertsOf(t, x, alertRotationOpen); len(a) != 0 || !x.rotatedSince(v) || !x.rotatedSince(f.secrets) {
			t.Fatalf("signed %v: alerts %+v, new keys %v %v", signed, a, x.rotatedSince(v), x.rotatedSince(f.secrets))
		}
		n := len(f.srv.Heads(v))
		_, err = x.b.SyncNow()
		must(t, err)
		if len(f.srv.Heads(v)) != n {
			t.Fatal("re-anchored twice")
		}
	}
}

// TestRemoveDeviceUnreadableItems: when only the items of a vault cannot be read, the removal changes its key at once.
func TestRemoveDeviceUnreadableItems(t *testing.T) {
	f := newFamily(t)
	v := f.adminVault(false)
	x := f.desk()
	x.pair()
	f.bob.put(v, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "neu"})
	f.net.hide = []logs.ID{v}
	must(t, x.b.RemoveDevice(f.phone.d.Authority().String()))
	if x.app.s.reanchor || !x.rotatedSince(v) {
		t.Fatalf("re-anchoring pending %v, new key %v", x.app.s.reanchor, x.rotatedSince(v))
	}
}
