package devicelayer

import (
	"encoding/hex"
	"maps"
	"slices"
	"strings"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

// Records of the clients (04 IT-15): the logs carry ids only, so the names of the account's secrets vaults, orgs, groups
// and contacts, the names the user gave devices and security keys later, and the lists of an offboarding are notes in the
// personal vault (E2E-encrypted, synced between the own devices), and the name of a shared vault is one inside that vault,
// which every member reads. The tag says what a record is, the title is the name, and text fields hold ids in hex.
const (
	TagVault       = items.RecordTag + "vault"
	TagVaultName   = items.RecordTag + "vault-name"
	TagOrg         = items.RecordTag + "org"
	TagGroup       = items.RecordTag + "group"
	TagContact     = items.RecordTag + "contact"
	TagAuthority   = items.RecordTag + "authority-name" // 05 SH-8a
	TagOffboarding = items.RecordTag + "offboarding"    // 13 OB-2
	TagFavorites   = items.RecordTag + "favorites"      // 04 IT-17

	LabelVault     = "vault-id"
	LabelOrg       = "org-id"
	LabelGenesis   = "org-genesis" // the record keeps the org pin (02 PN-4, 07 §2)
	LabelGroup     = "group-id"
	LabelAccount   = "account-id"
	LabelIdentity  = "account-genesis" // the record keeps the acceptance of a contact (05 SH-11)
	LabelAuthority = "authority-id"
	LabelMember    = "member-id"
	LabelRotation  = "rotation"
)

// Record is a record: its name and its fields.
type Record struct {
	Name   string
	Fields []items.Field
}

// NewRecord returns the item of a record.
func NewRecord(tag, name string, fields map[string]string) *items.Plain {
	p := &items.Plain{Type: items.TypeNote, Title: name, Tags: []string{tag}}
	for _, l := range slices.Sorted(maps.Keys(fields)) {
		p.Fields = append(p.Fields, items.Field{Kind: items.KindText, Label: l, Value: fields[l]})
	}
	return p
}

// IsRecord reports whether an item is a record; nil is an item that this client does not read. Item lists hide records.
func IsRecord(p *items.Plain) bool {
	return p != nil && slices.ContainsFunc(p.Tags, func(t string) bool { return strings.HasPrefix(t, items.RecordTag) })
}

// Records returns the records with a tag among the items of a vault, sorted by name: of two records for one id the first
// name counts, in every client.
func Records(vault []*items.Plain, tag string) []Record {
	out := tagged(vault, tag)
	slices.SortStableFunc(out, func(a, b Record) int { return strings.Compare(a.Name, b.Name) })
	return out
}

func tagged(vault []*items.Plain, tag string) []Record {
	var out []Record
	for _, p := range vault {
		if p == nil || !slices.Contains(p.Tags, tag) {
			continue
		}
		out = append(out, Record{Name: p.Title, Fields: p.Fields})
	}
	return out
}

// ID returns the id in a field; ok is false if there is none.
func (r Record) ID(label string) (id logs.ID, ok bool) {
	b := r.bytes(label, logs.IDSize)
	if b == nil {
		return logs.ID{}, false
	}
	return logs.ID(b), true
}

// bytes returns the first value with a label that is size bytes in hex, or nil.
func (r Record) bytes(label string, size int) []byte {
	for _, f := range r.Fields {
		if b, err := hex.DecodeString(f.Value); f.Label == label && err == nil && len(b) == size {
			return b
		}
	}
	return nil
}

// NameOf returns the name of the first record whose field holds id.
func NameOf(rs []Record, label string, id logs.ID) (string, bool) {
	for _, r := range rs {
		if got, ok := r.ID(label); ok && got == id {
			return r.Name, true
		}
	}
	return "", false
}

// IDOf returns the id in a field of the first record of that name that has one.
func IDOf(rs []Record, label, name string) (logs.ID, bool) {
	for _, r := range rs {
		if id, ok := r.ID(label); ok && r.Name == name {
			return id, true
		}
	}
	return logs.ID{}, false
}

// NewContact returns the record of a contact the user accepted: its name and the genesis that was accepted, so that the
// other own devices accept the same account (05 SH-11).
func NewContact(name string, account logs.AccountRef) *items.Plain {
	return NewRecord(TagContact, name, map[string]string{LabelAccount: account.Account.String(),
		LabelIdentity: account.Genesis.String()})
}

// Contacts returns the accounts that an own device recorded as contacts, for sync.Engine.AcceptRecorded.
func Contacts(personal []*items.Plain) []logs.AccountRef {
	var out []logs.AccountRef
	for _, r := range tagged(personal, TagContact) {
		id, ok := r.ID(LabelAccount)
		genesis := r.bytes(LabelIdentity, crypto.KidSize)
		if ok && genesis != nil {
			out = append(out, logs.AccountRef{Account: id, Genesis: crypto.Kid(genesis)})
		}
	}
	return out
}

// Directory returns the secrets vaults recorded in the personal vault.
func Directory(personal []*items.Plain) []Vault {
	var out []Vault
	for _, r := range tagged(personal, TagVault) { // other records name a vault too (an offboarding)
		if id, ok := r.ID(LabelVault); ok {
			out = append(out, Vault{ID: id, Name: r.Name})
		}
	}
	return out
}

// Orgs returns the orgs recorded in the personal vault (PN-4). A record without a valid id and genesis hash is none.
func Orgs(personal []*items.Plain) []Org {
	var out []Org
	for _, r := range tagged(personal, TagOrg) {
		id, ok := r.ID(LabelOrg)
		if !ok || slices.ContainsFunc(out, func(o Org) bool { return o.ID == id }) {
			continue // a second record of an org: the first name wins
		}
		if b := r.bytes(LabelGenesis, logs.HashSize); b != nil {
			out = append(out, Org{ID: id, Name: r.Name, Genesis: logs.Hash(b)})
		}
	}
	return out
}

// VaultTitle returns the name that a shared vault carries, if any.
func VaultTitle(vault []*items.Plain) (string, bool) {
	for _, r := range tagged(vault, TagVaultName) {
		return r.Name, true
	}
	return "", false
}
