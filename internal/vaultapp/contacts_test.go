package vaultapp

import (
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

// TestContacts: the pinned accounts with their safety numbers, and the verification of one (spec/13 AV-7a, 02 PN-1).
func TestContacts(t *testing.T) {
	tm := newTeam(t)
	x := tm.x
	list, err := x.b.ListContacts()
	must(t, err)
	var bob, other *ContactView
	for i := range list {
		if list[i].AccountID == tm.bob.acct().String() {
			bob = &list[i]
		} else if list[i].Pin == "tofu" {
			other = &list[i]
		}
	}
	// the phone verified bob (newTeam); the pins are the account's
	if bob == nil || bob.Name != "Bob" || bob.Pin != "verified" || bob.Verified == nil ||
		bob.SafetyNumber != crypto.SafetyNumber(tm.w.phone.d.Log().GenesisKid(), tm.bob.d.Log().GenesisKid()) {
		t.Fatalf("%+v", list)
	}
	if other == nil || other.Verified != nil || other.Name != other.AccountID[:8] {
		t.Fatalf("%+v", list)
	}
	want := other.SafetyNumber
	for i := 1; i < len(list); i++ {
		if strings.ToLower(list[i-1].Name) > strings.ToLower(list[i].Name) {
			t.Fatalf("not sorted: %+v", list)
		}
	}
	// a number that differs changes nothing
	wantCode(t, x.b.VerifyContact(other.AccountID, "12345"), CodeInvalid)
	wantCode(t, x.b.VerifyContact("zz", want), CodeNotFound)
	wantCode(t, x.b.VerifyContact(logs.NewID().String(), want), CodeNotFound)
	must(t, x.b.VerifyContact(other.AccountID, strings.ReplaceAll(want, " ", "")))
	id := other.AccountID
	list, err = x.b.ListContacts()
	must(t, err)
	for _, c := range list {
		if c.AccountID == id {
			if c.Pin != "verified" || c.Verified == nil {
				t.Fatalf("%+v", c)
			}
		}
	}
	x.app.Lock()
	_, err = x.b.ListContacts()
	wantCode(t, err, CodeLocked)
}
