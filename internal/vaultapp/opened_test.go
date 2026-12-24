package vaultapp

import (
	"testing"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

// TestOpenedOnce (OI-85): a save opens only what changed, and no revision outlives the index that lists it.
func TestOpenedOnce(t *testing.T) {
	_, x := paired(t)
	s := x.app.s
	var mail *entry
	for _, e := range s.entries {
		mail = e
	}
	id, err := x.b.CreateItem(x.personalID(), ItemDraft{Type: "note", Title: "erst"})
	must(t, err)
	if s.entries[mail.key] != mail {
		t.Fatal("an unchanged item was opened again")
	}
	k, _ := parseItemID(id)
	old, _ := s.eng.VaultState(k.vault).Lookup(items.ID(k.item))
	must(t, x.b.UpdateItem(id, ItemDraft{Type: "note", Title: "dann"}))
	if _, held := s.opened[old.Blob]; held {
		t.Fatal("the replaced revision is still held")
	}
	if n := len(s.eng.VaultState(logs.ID(k.vault)).Triples()); len(s.opened) != n {
		t.Fatalf("%d opened entries for %d items", len(s.opened), n)
	}
	x.app.Lock()
	if len(s.opened) != 0 {
		t.Fatal("opened entries after the lock")
	}
}
