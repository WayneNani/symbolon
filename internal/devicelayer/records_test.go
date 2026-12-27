package devicelayer

import (
	"reflect"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

// TestRecords (04 IT-15): what the clients read from the records of a vault; a record that lacks its field or holds no id
// in it counts for nothing.
func TestRecords(t *testing.T) {
	a, b, hash := logs.NewID(), logs.NewID(), logs.HashOf([]byte("genesis"))
	kid := crypto.Kid{7}
	rec := func(tag, name string, kv ...string) *items.Plain {
		fields := map[string]string{}
		for i := 0; i < len(kv); i += 2 {
			fields[kv[i]] = kv[i+1]
		}
		return NewRecord(tag, name, fields)
	}
	vault := []*items.Plain{nil, {Type: items.TypeNote, Title: "no record", Tags: []string{"symbolon"}},
		rec(TagContact, "Zoe", LabelAccount, a.String()),
		rec(TagContact, "Ann", LabelAccount, a.String()), // the first name of an account counts
		rec(TagContact, "Bad", LabelAccount, "zz"),
		rec(TagContact, "Bob", LabelAccount, a.String()+"ab"),
		rec(TagContact, "Bob", LabelAccount, a.String()+"zz", "a", a.String(), "z", a.String()), // ids in other fields
		rec(TagContact, "Bob", LabelAccount, b.String()),
		NewContact("Cleo", logs.AccountRef{Account: b, Genesis: kid}),
		rec(TagContact, "Dan", LabelAccount, "zz", LabelIdentity, kid.String()),
		rec(TagContact, "Eve", LabelAccount, a.String(), LabelIdentity, "abcd"),
		rec(TagOrg, "no contact", LabelAccount, a.String(), LabelIdentity, kid.String()),
		rec(TagVault, "prod", LabelVault, a.String()),
		rec(TagVault, "bad", LabelVault, "abcd"),
		rec(TagVault, "dev", LabelVault, b.String()),
		rec(TagOffboarding, "prod", LabelVault, b.String(), LabelMember, a.String()), // no vault of the directory
		rec(TagOrg, "Team", LabelOrg, a.String(), LabelGenesis, hash.String()),
		rec(TagOrg, "none", LabelOrg, b.String()),
		rec(TagOrg, "short", LabelOrg, b.String(), LabelGenesis, "abcd"),
		rec(TagOrg, "bad", LabelGenesis, hash.String()),
	}
	contacts := Records(vault, TagContact)
	if len(contacts) != 9 || contacts[0].Name != "Ann" {
		t.Errorf("contacts %+v", contacts)
	}
	for id, want := range map[logs.ID]string{a: "Ann", b: "Bob", {}: ""} {
		if name, ok := NameOf(contacts, LabelAccount, id); name != want || ok != (want != "") {
			t.Errorf("%s is %q, %v", id, name, ok)
		}
	}
	for name, want := range map[string]logs.ID{"Bob": b, "Zoe": a, "Carl": {}} {
		if id, ok := IDOf(contacts, LabelAccount, name); id != want || ok != (want != logs.ID{}) {
			t.Errorf("%s is %s, %v", name, id, ok)
		}
	}
	if got := Contacts(vault); !reflect.DeepEqual(got, []logs.AccountRef{{Account: b, Genesis: kid}}) {
		t.Errorf("accepted contacts %+v", got)
	}
	if got := Directory(vault); !reflect.DeepEqual(got, []Vault{{ID: a, Name: "prod"}, {ID: b, Name: "dev"}}) {
		t.Errorf("directory %+v", got)
	}
	if got := Orgs(vault); !reflect.DeepEqual(got, []Org{{ID: a, Name: "Team", Genesis: hash}}) {
		t.Errorf("orgs %+v", got)
	}
	two := append(vault, NewRecord(TagOrg, "Team again", map[string]string{LabelOrg: a.String(), LabelGenesis: hash.String()}),
		NewRecord(TagOrg, "Zwei", map[string]string{LabelOrg: b.String(), LabelGenesis: hash.String()}))
	if got := Orgs(two); !reflect.DeepEqual(got, []Org{{ID: a, Name: "Team", Genesis: hash}, {ID: b, Name: "Zwei", Genesis: hash}}) {
		t.Errorf("orgs %+v", got)
	}
	if _, ok := VaultTitle(vault); ok {
		t.Error("a vault without a name record has a name")
	}
	if title, ok := VaultTitle(append(vault, NewRecord(TagVaultName, "Familie", nil))); !ok || title != "Familie" {
		t.Errorf("vault name %q, %v", title, ok)
	}
	for i, p := range vault {
		if IsRecord(p) != (i > 1) {
			t.Errorf("item %d: record %v", i, IsRecord(p))
		}
	}
}

// TestRecordFormat: tags and labels are stored; other clients read them.
func TestRecordFormat(t *testing.T) {
	want := &items.Plain{Type: "note", Title: "n", Tags: []string{"symbolon:org"}, Fields: []items.Field{
		{Kind: "text", Label: "account-id", Value: "4"}, {Kind: "text", Label: "group-id", Value: "3"},
		{Kind: "text", Label: "member-id", Value: "5"}, {Kind: "text", Label: "org-genesis", Value: "2"},
		{Kind: "text", Label: "org-id", Value: "1"}, {Kind: "text", Label: "rotation", Value: "6"},
		{Kind: "text", Label: "vault-id", Value: "0"}}}
	got := NewRecord(TagOrg, "n", map[string]string{LabelVault: "0", LabelOrg: "1", LabelGenesis: "2", LabelGroup: "3",
		LabelAccount: "4", LabelMember: "5", LabelRotation: "6"})
	if !reflect.DeepEqual(got, want) {
		t.Errorf("record %+v", got)
	}
	tags := []string{TagVault, TagVaultName, TagGroup, TagContact, TagOffboarding}
	if !reflect.DeepEqual(tags, []string{"symbolon:vault", "symbolon:vault-name", "symbolon:group", "symbolon:contact",
		"symbolon:offboarding"}) {
		t.Errorf("tags %q", tags)
	}
}
