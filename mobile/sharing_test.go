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

	c, err := p.app.AddContact("bob")
	must(t, err)
	if c.ID != bob.String() || c.Name != "bob" || c.Pin != sync.PinTOFU || c.Verified != "" {
		t.Fatalf("contact %+v", c)
	}
	if _, err := p.app.AddContact("me"); !errors.Is(err, vaultapp.CodeInvalid) {
		t.Fatalf("myself: %v", err)
	}
	if err := p.app.VerifyContact(c.ID, "1"); !errors.Is(err, vaultapp.CodeInvalid) {
		t.Fatalf("another number: %v", err)
	}
	must(t, p.app.VerifyContact(c.ID, c.SafetyNumber))
	cs, err := p.app.Contacts()
	must(t, err)
	if cs.Len() != 1 || cs.Get(0).Verified == "" || cs.Get(0).Pin != sync.PinVerified || cs.Get(1) != nil {
		t.Fatalf("contacts %+v", cs)
	}
	check, err := p.app.CheckContact(c.ID)
	if err != nil || *check != (ContactCheck{Status: "current"}) {
		t.Fatalf("check %+v %v", check, err)
	}
	if _, err := p.app.CheckContact("zz"); err == nil {
		t.Fatal("checked nobody")
	}
	if p.app.AcceptKeyChange(c.ID, "1") == nil || p.app.AcceptContactResolution(c.ID, "1") == nil {
		t.Fatal("accepted a change that is none")
	}

	// Bob's vault: accepted with the contact; the phone's account only writes there.
	_, err = p.app.SyncNow()
	must(t, err)
	a, err := p.app.VaultAccess(theirs.String())
	must(t, err)
	if a.Manage || a.Owner != "bob" || a.Role != "write" || a.Members.Get(0).Role != "admin" || a.Candidates.Len() != 0 {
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
	_, err = p.app.CreateItem(v, NewItemDraft("note", "wlan", ""))
	must(t, err)
	must(t, p.app.ShareVault(v, c.ID, "read", ""))
	a, err = p.app.VaultAccess(v)
	must(t, err)
	if m := a.Members.Get(0); !a.Manage || a.Name != "Haus" || a.Machines != 0 || a.Groups.Len() != 0 ||
		*m != (VaultMember{ID: c.ID, Name: "bob", Pin: "verified", Role: "read"}) {
		t.Fatalf("access %+v", a)
	}
	raw, err := hex.DecodeString(v)
	must(t, err)
	id := logs.ID(raw)
	_, err = o.eng.LoadVaultKeys(w.ctx, o.d, id)
	must(t, err)
	_, err = o.eng.SyncVault(w.ctx, id)
	must(t, err)
	reads, err := p.app.VaultReads(v)
	must(t, err)
	var named bool
	for i := range reads.Len() {
		r := reads.Get(i)
		named = named || r.Who == "bob" && r.Kind == "item" && r.Title == "wlan" && r.At != ""
	}
	if !named {
		t.Fatalf("reads %+v", reads)
	}
	pre, err := p.app.PreviewUnshare(v, c.ID)
	must(t, err)
	if pre.Unknown || pre.Changes.Len() != 0 || pre.Changes.Get(0) != nil {
		t.Fatalf("preview %+v", pre)
	}
	list, err := p.app.UnshareVault(v, c.ID)
	must(t, err)
	if list.Len() != 1 || list.Get(0).Title != "wlan" {
		t.Fatalf("bob could read %+v", list)
	}
	if _, err := p.app.UnshareVault(v, c.ID); err == nil {
		t.Fatal("removed twice")
	}
	if _, err := p.app.PreviewUnshare(v, c.ID); err == nil {
		t.Fatal("a preview for nobody")
	}
	if a, err = p.app.VaultAccess(v); err != nil || a.Candidates.Len() != 1 || a.Candidates.Get(0).Name != "bob" {
		t.Fatalf("access %+v %v", a, err)
	}
}

// TestContactCheck: a changed key and a fork as the screen shows them.
func TestContactCheck(t *testing.T) {
	served := "11111 22222"
	if got := *contactCheck(vaultapp.ContactCheck{Status: "key-changed", ServedSafetyNumber: &served}); got !=
		(ContactCheck{Status: "key-changed", ServedSafetyNumber: served}) {
		t.Fatalf("%+v", got)
	}
	fork := &vaultapp.ContactFork{Seq: 3}
	if got := *contactCheck(vaultapp.ContactCheck{Status: "forked", Fork: fork}); got != (ContactCheck{Status: "forked", ForkSeq: 3}) {
		t.Fatalf("%+v", got)
	}
	fork.Resolution = &vaultapp.LogPosition{Seq: 4, Hash: "ab"}
	if got := *contactCheck(vaultapp.ContactCheck{Status: "forked", Fork: fork}); got !=
		(ContactCheck{Status: "forked", ForkSeq: 3, Resolution: "ab", ResolutionSeq: 4}) {
		t.Fatalf("%+v", got)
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
	a, err := p.app.VaultAccess(v)
	must(t, err)
	if a.Groups.Len() != 1 || a.Groups.Get(1) != nil {
		t.Fatalf("groups %+v", a.Groups)
	}
	g := a.Groups.Get(0)
	if g.Org != "Familie" || g.People.Len() != 1 || g.People.Get(0).ID == "" || g.Holding.Len() != 0 {
		t.Fatalf("group %+v", g)
	}
	must(t, p.app.ShareVaultWithGroup(v, g.OrgID, g.GroupID, g.People.Get(0).ID, "write"))
	if a, err = p.app.VaultAccess(v); err != nil || a.Members.Len() != 1 || a.Groups.Get(0).Holding.Len() != 1 {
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
