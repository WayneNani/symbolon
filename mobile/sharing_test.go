package mobile

import (
	"encoding/hex"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
	"github.com/WayneNani/symbolon/internal/vaultapp"
)

// join makes o a member of a new org of the laptop's account.
func (w *world) join(o *device) logs.ID {
	w.t.Helper()
	l := w.laptop
	ref, err := l.eng.CreateOrg(w.ctx, l.d)
	must(w.t, err)
	inv, err := l.eng.Invite(w.ctx, ref.Org)
	must(w.t, err)
	must(w.t, o.eng.JoinOrg(w.ctx, inv))
	_, err = l.eng.SyncOrg(w.ctx, ref.Org)
	must(w.t, err)
	must(w.t, l.eng.AddMember(w.ctx, l.d, ref.Org, o.d.Log().Account()))
	return ref.Org
}

// TestSharing (05 §8, §9): the phone creates a vault, compares a contact, shares with it, sees what it read and takes the
// access again. What each step checks is tested in internal/vaultapp.
func TestSharing(t *testing.T) {
	w := newWorld(t)
	p := w.phone()
	p.pair()
	o, theirs := w.stranger()
	w.join(o) // the server lets a vault be shared only inside a common org
	bob := o.d.Log().Account()
	p.net.handles = map[string]logs.ID{"bob": bob}
	_, err := p.app.SyncNow()
	must(t, err)

	c, err := read[vaultapp.ContactView](p.app.AddContact("bob"))
	must(t, err)
	if c.AccountID != bob.String() || c.Name != "bob" || c.Pin != sync.PinTOFU || c.Verified != nil {
		t.Fatalf("contact %+v", c)
	}
	if _, err := p.app.AddContact("me"); !errors.Is(err, vaultapp.CodeInvalid) {
		t.Fatalf("myself: %v", err)
	}
	if err := p.app.VerifyContact(c.AccountID, "1"); !errors.Is(err, vaultapp.CodeInvalid) {
		t.Fatalf("another number: %v", err)
	}
	must(t, p.app.VerifyContact(c.AccountID, c.SafetyNumber))
	cs, err := read[[]vaultapp.ContactView](p.app.Contacts())
	must(t, err)
	if len(cs) != 1 || cs[0].Verified == nil || cs[0].Pin != sync.PinVerified {
		t.Fatalf("contacts %+v", cs)
	}
	check, err := read[vaultapp.ContactCheck](p.app.CheckContact(c.AccountID))
	if err != nil || check != (vaultapp.ContactCheck{Status: "current"}) {
		t.Fatalf("check %+v %v", check, err)
	}
	if _, err := p.app.CheckContact("zz"); err == nil {
		t.Fatal("checked nobody")
	}
	if p.app.AcceptKeyChange(c.AccountID, "1") == nil || p.app.AcceptContactResolution(c.AccountID, "1") == nil {
		t.Fatal("accepted a change that is none")
	}

	// Bob's vault: accepted with the contact; the phone's account only writes there.
	_, err = p.app.SyncNow()
	must(t, err)
	a, err := read[vaultapp.VaultAccess](p.app.VaultAccess(theirs.String()))
	must(t, err)
	if a.Manage || a.Owner != "bob" || a.Role != "write" || a.Members[0].Role != "admin" || len(a.Candidates) != 0 {
		t.Fatalf("access %+v", a)
	}
	if _, err := p.app.VaultReads(theirs.String()); err == nil {
		t.Fatal("reads without the right")
	}
	if _, err := p.app.VaultAccess("zz"); err == nil {
		t.Fatal("no vault")
	}

	v, err := p.app.CreateVault("Haus", "shared")
	must(t, err)
	_, err = p.app.CreateItem(v, `{"type":"note","title":"wlan"}`)
	must(t, err)
	must(t, p.app.ShareVault(v, c.AccountID, "read", ""))
	a, err = read[vaultapp.VaultAccess](p.app.VaultAccess(v))
	must(t, err)
	if m := a.Members[0]; !a.Manage || a.Name != "Haus" || a.Machines != 0 || len(a.Groups) != 0 ||
		m != (vaultapp.VaultMember{VaultPerson: vaultapp.VaultPerson{AccountID: c.AccountID, Name: "bob", Pin: "verified"}, Role: "read"}) {
		t.Fatalf("access %+v", a)
	}
	raw, err := hex.DecodeString(v)
	must(t, err)
	id := logs.ID(raw)
	_, err = o.eng.LoadVaultKeys(w.ctx, o.d, id)
	must(t, err)
	_, err = o.eng.SyncVault(w.ctx, id)
	must(t, err)
	reads, err := read[[]vaultapp.VaultRead](p.app.VaultReads(v))
	must(t, err)
	var named bool
	for i := range len(reads) {
		r := reads[i]
		named = named || r.Who == "bob" && r.Kind == "item" && r.Title == "wlan" && r.At != ""
	}
	if !named {
		t.Fatalf("reads %+v", reads)
	}
	pre, err := read[vaultapp.RemovalPreview](p.app.PreviewUnshare(v, c.AccountID))
	must(t, err)
	if pre.Unknown || len(pre.Changes) != 0 {
		t.Fatalf("preview %+v", pre)
	}
	list, err := read[[]vaultapp.ExposedItem](p.app.UnshareVault(v, c.AccountID))
	must(t, err)
	if len(list) != 1 || list[0].Title != "wlan" {
		t.Fatalf("bob could read %+v", list)
	}
	if _, err := p.app.UnshareVault(v, c.AccountID); err == nil {
		t.Fatal("removed twice")
	}
	if _, err := p.app.PreviewUnshare(v, c.AccountID); err == nil {
		t.Fatal("a preview for nobody")
	}
	if a, err = read[vaultapp.VaultAccess](p.app.VaultAccess(v)); err != nil || len(a.Candidates) != 1 || a.Candidates[0].Name != "bob" {
		t.Fatalf("access %+v %v", a, err)
	}
}

// TestShareWithGroup: a group of an org the account records.
func TestShareWithGroup(t *testing.T) {
	w := newWorld(t)
	o, _ := w.stranger()
	l, org := w.laptop, w.join(o)
	group := logs.NewID()
	must(t, l.eng.SetGroup(w.ctx, l.d, org, group, []logs.ID{o.d.Log().Account()}, []logs.ID{}))
	pin, _ := l.eng.OrgPin(org)
	l.put(devicelayer.NewRecord(devicelayer.TagOrg, "Familie", map[string]string{devicelayer.LabelOrg: org.String(),
		devicelayer.LabelGenesis: pin.Org.Genesis.String()}))
	p := w.phone()
	p.pair()
	v, err := p.app.CreateVault("Haus", "shared")
	must(t, err)
	a, err := read[vaultapp.VaultAccess](p.app.VaultAccess(v))
	must(t, err)
	if len(a.Groups) != 1 {
		t.Fatalf("groups %+v", a.Groups)
	}
	g := a.Groups[0]
	if g.Org != "Familie" || len(g.People) != 1 || g.People[0].AccountID == "" || len(g.Holding) != 0 {
		t.Fatalf("group %+v", g)
	}
	must(t, p.app.ShareVaultWithGroup(v, g.OrgID, g.GroupID, g.People[0].AccountID, "write"))
	if a, err = read[vaultapp.VaultAccess](p.app.VaultAccess(v)); err != nil || len(a.Members) != 1 || len(a.Groups[0].Holding) != 1 {
		t.Fatalf("access %+v %v", a, err)
	}
}

// TestSharingLocked: a locked app answers nothing.
func TestSharingLocked(t *testing.T) {
	w := newWorld(t)
	p := w.phone()
	p.pair()
	p.app.Lock()
	for name, call := range map[string]func() error{
		"contacts": func() error { _, err := p.app.Contacts(); return err },
		"access":   func() error { _, err := p.app.VaultAccess("a"); return err },
		"create":   func() error { _, err := p.app.CreateVault("a", "shared"); return err },
	} {
		if err := call(); !errors.Is(err, vaultapp.CodeLocked) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
