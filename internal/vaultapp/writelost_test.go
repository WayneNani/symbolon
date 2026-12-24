package vaultapp

import (
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

// Writing into a shared vault while it changes at the server (04 SY-3, 05 RV-9, internal/devicelayer/write.go).

// shared returns the items of the family vault in the app.
func (f *family) sharedItems(x *desk) []ItemSummary {
	f.t.Helper()
	list, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "vault", VaultID: f.shared.String()}})
	must(f.t, err)
	return list
}

func (f *family) lowered(role string) { f.srv.SetRole(f.shared, f.phone.acct(), role) }

// changed is the draft of the shared login with a new title; the password is left out.
func changed(d ItemDetail) ItemDraft {
	return ItemDraft{Type: "login", Title: "Neuer Titel", Fields: []DraftField{{ID: ptr(d.Fields[0].ID), Kind: "password"}}}
}

func (x *desk) detail(id string) ItemDetail {
	x.w.t.Helper()
	d, err := x.b.GetItem(id)
	must(x.w.t, err)
	return d
}

// TestWriteLosesRaces: three lost races in a row, and the new item is in the vault once.
func TestWriteLosesRaces(t *testing.T) {
	f := newFamily(t)
	x := f.desk()
	x.pair()
	races := 0
	f.net.onPutHead = func() {
		if races++; races <= 3 {
			f.bob.put(f.shared, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "von Bob"})
		}
	}
	_, err := x.b.CreateItem(f.shared.String(), ItemDraft{Type: "note", Title: "von Alice"})
	must(t, err)
	if n := len(f.sharedItems(x)); n != 1+3+1 {
		t.Fatalf("%d items", n)
	}
	f.net.onPutHead = func() { f.bob.put(f.shared, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "von Bob"}) }
	_, err = x.b.CreateItem(f.shared.String(), ItemDraft{Type: "note", Title: "nie"})
	wantCode(t, err, CodeVaultBusy)
}

// TestWriteWhileLowered: the role is lowered at the server only. The write waits for it; the lock ends the wait.
func TestWriteWhileLowered(t *testing.T) {
	f := newFamily(t)
	x := f.desk()
	x.pair()
	f.lowered("read")
	f.clock.onSleep = func() { f.lowered("write") }
	_, err := x.b.CreateItem(f.shared.String(), ItemDraft{Type: "note", Title: "nach dem Warten"})
	must(t, err)
	f.lowered("read")
	f.clock.onSleep = func() { f.clock.onSleep = nil; x.lockAsked() }
	_, err = x.b.CreateItem(f.shared.String(), ItemDraft{Type: "note", Title: "nie"})
	wantCode(t, err, CodeLocked)
}

// TestSaveToPersonal: alice edits a login of the family vault while bob takes her right to write or removes her. Nothing
// is written there and nothing by itself elsewhere. On her choice the draft becomes a new item of her own vault, with the
// password that the draft leaves out.
func TestSaveToPersonal(t *testing.T) {
	for name, tc := range map[string]struct {
		loses func(f *family)
		sync  bool // a sync finds it out before the save
	}{
		"demoted":               {func(f *family) { f.bob.sets(f.shared, f.phone.acct(), logs.RoleRead) }, false},
		"demoted, synced":       {func(f *family) { f.bob.sets(f.shared, f.phone.acct(), logs.RoleRead) }, true},
		"lowered at the server": {func(f *family) { f.lowered("read") }, false},
		"removed":               {(*family).removesAlice, false},
		"removed, synced":       {(*family).removesAlice, true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFamily(t)
			x := f.desk()
			x.pair()
			id := f.sharedItems(x)[0].ID
			draft := changed(x.detail(id))
			tc.loses(f)
			if tc.sync {
				_, err := x.b.SyncNow()
				must(t, err)
			}
			personal := x.app.s.personal()
			before := len(x.app.s.eng.VaultState(personal).Triples())
			wantCode(t, x.b.UpdateItem(id, draft), CodeWriteLost)
			if !tc.sync { // the app does not offer the vault any more
				ov, err := x.b.GetOverview()
				must(t, err)
				for _, v := range ov.Vaults {
					if v.ID == f.shared.String() && v.Writable {
						t.Fatal("still writable")
					}
				}
			}
			if n := len(x.app.s.eng.VaultState(personal).Triples()); n != before {
				t.Fatal("saved without being asked")
			}
			own, err := x.b.SaveToPersonal(id, draft)
			must(t, err)
			d := x.detail(own)
			pw, err := x.b.RevealField(own, d.Fields[0].ID)
			must(t, err)
			if d.Title != "Neuer Titel" || d.VaultID != personal.String() || pw != "wlan-password-Familie" {
				t.Fatalf("%+v %q", d, pw)
			}
			// A new item that the vault did not take.
			own, err = x.b.SaveToPersonal("", ItemDraft{Type: "note", Title: "neu"})
			must(t, err)
			if d := x.detail(own); d.Title != "neu" {
				t.Fatalf("%+v", d)
			}
		})
	}
}

func (f *family) removesAlice() {
	_, err := f.bob.eng.Revoke(f.ctx, f.bob.d, f.shared, []logs.ID{f.phone.acct()})
	must(f.t, err)
}

// TestSaveToPersonalRefused: what cannot be copied, and what the app does not know.
func TestSaveToPersonalRefused(t *testing.T) {
	f := newFamily(t)
	x := f.desk()
	x.pair()
	id := f.sharedItems(x)[0].ID
	draft := changed(x.detail(id))
	_, err := x.b.SaveToPersonal(itemID(key{vault: f.shared, item: logs.NewID()}), draft)
	wantCode(t, err, CodeNotFound)
	_, err = x.b.SaveToPersonal("", draft) // names a field of an item that is not named
	wantCode(t, err, CodeInvalid)
	bad := draft
	bad.Fields = []DraftField{{ID: ptr("r9-0"), Kind: "password"}}
	_, err = x.b.SaveToPersonal(id, bad)
	wantCode(t, err, CodeInvalid)
	x.app.s.local = errInjected // offline: nothing is written, and the vault is not the reason
	x.app.s.vaults[0].writable = false
	_, err = x.b.SaveToPersonal(id, draft)
	wantCode(t, err, CodeInvalid)
	x.app.s.local, x.app.s.vaults[0].writable = nil, true
	// The entries of a vault that comes back, and those at the lock, are not kept.
	f.removesAlice()
	_, err = x.b.SyncNow()
	must(t, err)
	s := x.app.s
	if len(s.former) != 1 {
		t.Fatalf("former %v", s.former)
	}
	s.keepLost(append(s.vaults, &vaultInfo{id: f.shared}))
	if len(s.former) != 0 {
		t.Fatalf("former %v", s.former)
	}
	s.former = map[key]*entry{{vault: f.shared}: nil}
	s.wipe()
	if s.former != nil {
		t.Fatal("kept over the lock")
	}
}

// TestSaveToPersonalPolicy (13 PO-6): an item of an org vault whose policy forbids exports is not copied.
func TestSaveToPersonalPolicy(t *testing.T) {
	f := newFamily(t)
	org := f.bob.eng.State().Orgs[0].Org.Org
	p := logs.DefaultPolicy()
	p.Export = false
	_, err := f.bob.eng.SetPolicy(f.ctx, f.bob.d, org, p)
	must(t, err)
	x := f.desk()
	x.pair()
	list, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "vault", VaultID: f.teamVlt.String()}})
	must(t, err)
	draft := changed(x.detail(list[0].ID))
	wantCode(t, x.b.UpdateItem(list[0].ID, draft), CodeWriteLost)
	_, err = x.b.SaveToPersonal(list[0].ID, draft)
	wantCode(t, err, CodeNoCopies)
	p.Export = true
	_, err = f.bob.eng.SetPolicy(f.ctx, f.bob.d, org, p)
	must(t, err)
	_, err = x.b.SyncNow()
	must(t, err)
	_, err = x.b.SaveToPersonal(list[0].ID, draft)
	must(t, err)
}

// lockAsked asks for a lock while an operation runs and returns when the operation is cancelled.
func (x *desk) lockAsked() {
	go x.app.Lock()
	for !x.app.gate.requested() {
		time.Sleep(time.Millisecond)
	}
}
