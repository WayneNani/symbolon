package vaultapp

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// family is a world where bob runs an org with alice as member and shares two vaults with her: an account-owned
// vault with write access and an org vault with read access. alice's phone has a secrets vault in its directory.
type family struct {
	*world
	bob                      *other
	secrets, shared, teamVlt logs.ID
}

func newFamily(t *testing.T) *family {
	w := newWorld(t)
	f := &family{world: w, bob: w.account("bob", "bob-laptop")}
	ctx := w.ctx
	ref, err := f.bob.eng.CreateOrg(ctx, f.bob.d)
	must(t, err)
	inv, err := f.bob.eng.Invite(ctx, ref.Org)
	must(t, err)
	must(t, w.phone.eng.JoinOrg(ctx, inv))
	_, err = f.bob.eng.SyncOrg(ctx, ref.Org)
	must(t, err)
	must(t, f.bob.eng.AddMember(ctx, f.bob.d, ref.Org, w.phone.acct()))

	f.shared = f.bob.vault(nil, "Familie", sync.Share{Account: w.phone.acct(), Role: logs.RoleWrite})
	f.teamVlt = f.bob.vault(&ref.Org, "", sync.Share{Account: w.phone.acct(), Role: logs.RoleRead})

	// alice's secrets vault, recorded in her personal vault as the CLI does.
	f.secrets, err = w.phone.eng.CreateVault(ctx, w.phone.d, logs.VaultSecrets, nil)
	must(t, err)
	_, err = w.phone.eng.SyncVault(ctx, f.secrets)
	must(t, err)
	w.phone.put(f.secrets, logs.NewID(), &items.Plain{Type: items.TypeAPIKey, Title: "DB_PASSWORD",
		Fields: []items.Field{{Kind: items.KindAPIKey, Value: "k"}}})
	w.phone.put(w.phone.personal(), logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "prod",
		Tags: []string{"symbolon:vault"}, Fields: []items.Field{{Kind: items.KindText, Label: "vault-id",
			Value: f.secrets.String()}, {Kind: items.KindText, Label: "vault-id", Value: "zz"},
			{Kind: items.KindText, Label: "vault-id", Value: "abcd"}, {Kind: items.KindText, Label: "other", Value: "x"}}})
	return f
}

// vault creates a shared vault of bob (owned by an org if org is set) with an item and a name record, and grants
// it.
func (o *other) vault(org *logs.ID, name string, share sync.Share) logs.ID {
	t := o.w.t
	v, err := o.eng.CreateVault(o.w.ctx, o.d, logs.VaultShared, org)
	must(t, err)
	_, err = o.eng.SyncVault(o.w.ctx, v)
	must(t, err)
	o.put(v, logs.NewID(), &items.Plain{Type: items.TypeLogin, Title: "WLAN " + name,
		Fields: []items.Field{{Kind: items.KindPassword, Value: "wlan-password-" + name}}})
	if name != "" {
		o.put(v, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: name, Tags: []string{"symbolon:vault-name"}})
	}
	must(t, o.eng.Grant(o.w.ctx, o.d, v, []sync.Share{share}))
	return v
}

func TestVaultsOfAllKinds(t *testing.T) {
	f := newFamily(t)
	x := f.desk()
	x.pair()
	ov, err := x.b.GetOverview()
	must(t, err)
	if len(ov.Vaults) != 4 {
		t.Fatalf("vaults %+v", ov.Vaults)
	}
	byID := map[string]VaultSummary{}
	for _, v := range ov.Vaults {
		byID[v.ID] = v
	}
	sec, fam, team := byID[f.secrets.String()], byID[f.shared.String()], byID[f.teamVlt.String()]
	if sec.Section != "secrets" || sec.Name != "prod" || !sec.Writable || sec.ItemCount != 1 {
		t.Fatalf("secrets vault %+v", sec)
	}
	if fam.Section != "family" || fam.Name != "Familie" || !fam.Writable || fam.ItemCount != 1 {
		t.Fatalf("family vault %+v", fam)
	}
	if team.Section != "team" || team.Name != f.teamVlt.String()[:8] || team.Writable || team.ItemCount != 1 {
		t.Fatalf("team vault %+v", team)
	}
	if ov.Vaults[0].Color == ov.Vaults[1].Color {
		t.Fatal("colours repeat")
	}
	shared, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "vault", VaultID: fam.ID}})
	must(t, err)
	if len(shared) != 1 || !slices.Contains(shared[0].Badges, "shared") {
		t.Fatalf("shared items %+v", shared)
	}
	d, err := x.b.GetItem(shared[0].ID)
	must(t, err)
	if d.Sharing.Kind != "vault" || *d.Sharing.Members != 2 || d.LastModified.By != f.bob.acct().String()[:8] {
		t.Fatalf("shared detail %+v", d)
	}
	// Writes go to writable vaults only.
	_, err = x.b.CreateItem(fam.ID, ItemDraft{Type: "note", Title: "von Alice"})
	must(t, err)
	_, err = x.b.CreateItem(team.ID, ItemDraft{Type: "note", Title: "nope"})
	wantCode(t, err, CodeWriteLost)
	teamItems, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "vault", VaultID: team.ID}})
	must(t, err)
	wantCode(t, x.b.MoveToTrash(teamItems[0].ID), CodeWriteLost)
	// bob sees alice's item.
	_, err = f.bob.eng.SyncVault(f.ctx, f.shared)
	must(t, err)
	if n := len(f.bob.eng.VaultState(f.shared).Triples()); n != 3 {
		t.Fatalf("bob sees %d items", n)
	}
	// Directory records and name records never show up as items.
	all, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}})
	must(t, err)
	for _, it := range all {
		if it.Title == "prod" || it.Title == "Familie" {
			t.Fatalf("record listed: %+v", it)
		}
	}
}

func TestFailingVaultsAreSkipped(t *testing.T) {
	f := newFamily(t)
	x := f.desk()
	x.pair()
	// The server withholds the blobs of the shared vault and of the secrets vault after a new write: the sync
	// reports them, shows what it held before and keeps the rest usable.
	f.bob.put(f.shared, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "neu"})
	f.phone.put(f.secrets, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "neu"})
	f.net.hide = []logs.ID{f.shared, f.secrets}
	st, err := x.b.SyncNow()
	must(t, err)
	if st.State != "ok" || !slices.Contains(st.FailedVaults, f.shared.String()) ||
		!slices.Contains(st.FailedVaults, f.secrets.String()) {
		t.Fatalf("status %+v", st)
	}
	ov, err := x.b.GetOverview()
	must(t, err)
	writable := map[string]bool{}
	for _, v := range ov.Vaults {
		if v.ItemCount != 1 && v.Section != "personal" {
			t.Errorf("%s has %d items", v.Name, v.ItemCount)
		}
		writable[v.ID] = v.Writable
	}
	if w, listed := writable[f.shared.String()]; len(writable) != 4 || !listed || w || writable[f.secrets.String()] {
		t.Fatalf("vaults %+v", ov.Vaults)
	}
	if len(alertsOf(t, x, alertServerBehind)) != 1 || len(alertsOf(t, x, alertContradiction)) != 0 {
		t.Fatal("no alert says what the server lacks")
	}
	f.net.hide = nil
	f.net.listErr = errInjected
	st, err = x.b.SyncNow()
	must(t, err)
	if st.State != "error" || *st.Problem != "unknown" {
		t.Fatalf("status %+v", st)
	}
	f.net.listErr = nil
	st, err = x.b.SyncNow()
	must(t, err)
	if st.State != "ok" || len(st.FailedVaults) != 0 {
		t.Fatalf("status %+v", st)
	}
}

// TestWaitingVaultIsNamed (07 XC-2): bob wrote into the shared vault and rotated his account without anchoring it (03
// AN-1). The app names that vault once, compares everything else with the account's other devices and syncs. Nothing is deleted
// by itself in it (04 TR-3).
func TestWaitingVaultIsNamed(t *testing.T) {
	for _, during := range []bool{false, true} { // before the sync, or between its vaults and the comparison
		f := newFamily(t)
		x := f.desk()
		x.pair()
		f.trashed(f.bob, f.shared, 31)
		heads := f.heads(f.shared)
		waits := func() {
			f.bob.put(f.shared, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "neu"})
			_, err := f.phone.eng.LoadVaultKeys(f.ctx, f.phone.d, f.shared)
			must(t, err)
			_, err = f.phone.eng.SyncVault(f.ctx, f.shared)
			must(t, err)
			out, err := f.bob.d.Rotate(logs.ReasonScheduled, f.bob.eng.VaultLog(f.bob.personal()))
			must(t, err)
			must(t, f.bob.eng.Publish(f.ctx, out))
			_, err = f.phone.eng.PublishGossip(f.ctx, f.phone.d.AK(), f.phone.d.AKEpoch())
			must(t, err)
		}
		if during {
			f.net.onGossip = func() error { f.net.onGossip = nil; waits(); return nil }
		} else {
			waits()
		}
		st, err := x.b.SyncNow()
		must(t, err)
		if st.State != "ok" || !slices.Equal(st.FailedVaults, []string{f.shared.String()}) {
			t.Fatalf("during the sync %v: status %+v", during, st)
		}
		if got := f.heads(f.shared) - heads; got != 1 {
			t.Fatalf("during the sync %v: %d heads, want only bob's", during, got)
		}
	}
}

func TestAttachments(t *testing.T) {
	_, x := paired(t)
	list, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}})
	must(t, err)
	id := list[0].ID
	src := filepath.Join(t.TempDir(), "rechnung.pdf")
	data := bytes.Repeat([]byte("pdf"), 1000)
	must(t, os.WriteFile(src, data, 0o600))

	// Cancelled dialogs.
	a, err := x.b.AddAttachment(id)
	must(t, err)
	if a != nil {
		t.Fatal("cancelled add returned an attachment")
	}
	x.dt.openPath = src
	a, err = x.b.AddAttachment(id)
	must(t, err)
	if a.Name != "rechnung.pdf" || a.MediaType != "application/pdf" || a.Size != uint64(len(data)) {
		t.Fatalf("attachment %+v", a)
	}
	other := filepath.Join(t.TempDir(), "x.unknownext")
	must(t, os.WriteFile(other, []byte("x"), 0o600))
	x.dt.openPath = other
	b, err := x.b.AddAttachment(id)
	must(t, err)
	if b.MediaType != "application/octet-stream" {
		t.Fatal(b.MediaType)
	}
	d, err := x.b.GetItem(id)
	must(t, err)
	if len(d.Attachments) != 2 {
		t.Fatalf("attachments %+v", d.Attachments)
	}
	// An update carries the attachments over (AT-4).
	must(t, x.b.UpdateItem(id, ItemDraft{Type: "login", Title: "Mail", Fields: []DraftField{
		{ID: ptr(d.Fields[0].ID), Kind: "username"}, {ID: ptr(d.Fields[1].ID), Kind: "password"}}}))

	ok, err := x.b.SaveAttachment(id, a.ID)
	must(t, err)
	if ok {
		t.Fatal("cancelled save reported success")
	}
	dst := filepath.Join(t.TempDir(), "out.pdf")
	x.dt.savePath = dst
	ok, err = x.b.SaveAttachment(id, a.ID)
	must(t, err)
	got, err := os.ReadFile(dst)
	must(t, err)
	if !ok || !bytes.Equal(got, data) {
		t.Fatal("saved file differs")
	}
	// A withheld chunk leaves no file behind (AT-10).
	x.w.net.failAt = x.w.net.calls + 1
	dst2 := filepath.Join(filepath.Dir(dst), "second.pdf")
	x.dt.savePath = dst2
	_, err = x.b.SaveAttachment(id, a.ID)
	wantCode(t, err, CodeUnknown)
	entries, _ := os.ReadDir(filepath.Dir(dst))
	if len(entries) != 1 {
		t.Fatalf("leftover files: %v", entries)
	}
	_, err = x.b.SaveAttachment(id, "zz")
	wantCode(t, err, CodeNotFound)
	_, err = x.b.SaveAttachment(id, logs.NewID().String())
	wantCode(t, err, CodeNotFound)
	x.dt.savePath = filepath.Join(t.TempDir(), "missing-dir", "x")
	_, err = x.b.SaveAttachment(id, a.ID)
	wantCode(t, err, CodeUnknown)

	must(t, x.b.RemoveAttachment(id, b.ID))
	d, err = x.b.GetItem(id)
	must(t, err)
	if len(d.Attachments) != 1 || d.Attachments[0].ID != a.ID {
		t.Fatalf("after removal %+v", d.Attachments)
	}
	wantCode(t, x.b.RemoveAttachment(id, b.ID), CodeNotFound)

	// Refusals: dialog errors, directories, TOTP items, the last attachment of a file item.
	x.dt.dlgErr = errInjected
	_, err = x.b.AddAttachment(id)
	wantCode(t, err, CodeUnknown)
	_, err = x.b.SaveAttachment(id, a.ID)
	wantCode(t, err, CodeUnknown)
	x.dt.dlgErr = nil
	x.dt.openPath = t.TempDir()
	_, err = x.b.AddAttachment(id)
	wantCode(t, err, CodeInvalid)
	x.dt.openPath = filepath.Join(t.TempDir(), "missing")
	_, err = x.b.AddAttachment(id)
	wantCode(t, err, CodeUnknown)
	ov, err := x.b.GetOverview()
	must(t, err)
	totpID, err := x.b.CreateItem(ov.Vaults[0].ID, ItemDraft{Type: "totp", Title: "2FA", TotpSecret: ptr("JBSWY3DPEHPK3PXP")})
	must(t, err)
	x.dt.openPath = src
	_, err = x.b.AddAttachment(totpID)
	wantCode(t, err, CodeInvalid)
	_, err = x.b.AddAttachment("bad")
	wantCode(t, err, CodeNotFound)
}

func TestSecurityReport(t *testing.T) {
	w := newWorld(t)
	pv := w.phone.personal()
	for i, title := range []string{"A", "B"} {
		w.phone.put(pv, logs.NewID(), &items.Plain{Type: items.TypeLogin, Title: title,
			URLs:   []string{"https://github.com/login"},
			Fields: []items.Field{{Kind: items.KindPassword, Value: "password"}}, PwChanged: uint64(1 + i)})
	}
	x := w.desk()
	x.pair()
	r, err := x.b.GetSecurityReport()
	must(t, err)
	if r.Weak != 2 || r.Reused != 2 || r.Old != 2 || r.BreachCheck.Status != "off" || r.BreachCheck.Total != 2 {
		t.Fatalf("report %+v", r)
	}
	if r.RecoveryCodes.Remaining != 8 || r.RecoveryCodes.Total != 8 {
		t.Fatalf("codes %+v", r.RecoveryCodes)
	}
	if len(r.Devices) != 2 {
		t.Fatalf("devices %+v", r.Devices)
	}
	names := []string{}
	for _, d := range r.Devices {
		names = append(names, d.Name)
		if d.Kind != "device" || d.KeyStorage != "software" {
			t.Fatalf("device %+v", d)
		}
	}
	if !slices.Contains(names, "phone") || !slices.Contains(names, "laptop") {
		t.Fatalf("names %v", names)
	}
	cats := map[string]int{}
	for _, f := range r.Findings {
		cats[f.Category]++
	}
	if cats["weak"] != 2 || cats["reused"] != 2 || cats["old"] != 2 {
		t.Fatalf("findings %v", cats)
	}
	wantCode(t, x.b.ResolveAlert("a", "confirm"), CodeNotFound)
	x.app.Lock()
	wantCode(t, x.b.ResolveAlert("a", "confirm"), CodeLocked)
}
