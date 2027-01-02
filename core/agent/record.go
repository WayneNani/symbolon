package agent

import (
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

// Errors of the record lookup and the released value (AG-6, AG-9).
const (
	// ErrNoRecord reports a machine without a live agent record of the own account (AG-6).
	ErrNoRecord Error = "agent: no agent record for this machine"
	// ErrAmbiguous reports more than one live agent record for the same machine (AG-6 d).
	ErrAmbiguous Error = "agent: more than one agent record for this machine"
	// ErrSecretItem reports a referenced item that is not live in the record's vault or has no such field (AG-9).
	ErrSecretItem Error = "agent: the secret's item or field is missing" //nolint:gosec // G101: an error message
	// ErrSecretAuthor reports a referenced item whose title and value another account wrote (a co-writer of a shared vault,
	// AG-9) and the owner did not check. The owner saving the item in the editor clears it.
	ErrSecretAuthor Error = "agent: the secret's item was written by another account and not checked since" //nolint:gosec // G101: an error message
)

// Found is a live agent record found in a vault: the vault, the record item, the item's title (the agent's name as
// the human shows it) and the record.
type Found struct {
	Vault  logs.ID
	Item   logs.ID
	Name   string
	Record *items.AgentRecord
}

// Candidate is an item a device read: its vault and id, the author account of the accepted revision and the
// plaintext (nil for one outside the schema).
type Candidate struct {
	Vault  logs.ID
	Item   logs.ID
	Author logs.ID
	Plain  *items.Plain
}

// FindRecord returns the only live agent record for the machine among the items a device read whose author is the
// own account (AG-6): none is ErrNoRecord, two or more ErrAmbiguous.
func FindRecord(list []Candidate, own, machine logs.ID) (Found, error) {
	var out []Found
	for _, c := range list {
		f, ok := recordOf(c, own, machine)
		if ok {
			out = append(out, f)
		}
	}
	if len(out) == 0 {
		return Found{}, ErrNoRecord
	}
	if len(out) > 1 {
		return Found{}, ErrAmbiguous
	}
	return out[0], nil
}

// recordOf returns the record of a candidate if it is a live agent item of the own account for the machine.
func recordOf(c Candidate, own, machine logs.ID) (Found, bool) {
	if c.Plain == nil {
		return Found{}, false
	}
	if c.Author != own {
		return Found{}, false
	}
	r, ok := c.Plain.AgentFor(items.ID(machine))
	if !ok {
		return Found{}, false
	}
	return Found{Vault: c.Vault, Item: c.Item, Name: c.Plain.Title, Record: r}, true
}

// valueKinds are the field kinds that hold an item's value, in order of preference (as a machine's secrets).
var valueKinds = []string{items.KindAPIKey, items.KindPassword, items.KindAPISecret, items.KindHidden,
	items.KindSSHPrivateKey, items.KindPIN, items.KindPassphrase}

// valueLabel is the field label that marks an item's value explicitly.
const valueLabel = "value"

// Value returns the value a secret releases from its item's plaintext (AG-9, AG-11): with a field name, the first
// field whose label, else whose kind, is that name; without one, the field labelled "value", else the first field of
// the first kind in valueKinds, else the first field. A tombstone, an item in the trash, an unsupported item, a
// missing field or an empty value is ErrSecretItem, as is a nil plaintext (outside the schema).
func Value(p *items.Plain, field string) ([]byte, error) {
	if !live(p) {
		return nil, ErrSecretItem
	}
	v := pick(p.Fields, field) // "" for a missing field
	if v == "" {
		return nil, ErrSecretItem
	}
	return []byte(v), nil
}

// live reports whether a secret's item can release anything: a plaintext in the schema (nil is one outside it,
// IT-13), supported, neither a tombstone nor in the trash.
func live(p *items.Plain) bool {
	if p == nil {
		return false
	}
	if !p.Supported() {
		return false
	}
	if p.IsTombstone() {
		return false
	}
	return !p.InTrash()
}

// pick selects a field value (see Value); "" if there is none.
func pick(fields []items.Field, name string) string {
	if name != "" {
		v, _ := named(fields, name)
		return v
	}
	if v, ok := named(fields, valueLabel); ok {
		return v
	}
	for _, k := range valueKinds {
		for _, f := range fields {
			if f.Kind == k {
				return f.Value
			}
		}
	}
	if len(fields) == 0 {
		return ""
	}
	return fields[0].Value
}

// named returns the value of the first field labelled name, else of the first field of kind name.
func named(fields []items.Field, name string) (string, bool) {
	for _, f := range fields {
		if f.Label == name {
			return f.Value, true
		}
	}
	for _, f := range fields {
		if f.Kind == name {
			return f.Value, true
		}
	}
	return "", false
}
