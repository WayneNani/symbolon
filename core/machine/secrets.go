package machine

import (
	"bytes"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

// Field is one named value of a secret: the item field's kind, its label (may be empty) and its value. It prints as
// crypto.Redacted.
type Field struct {
	Kind  string `cbor:"kind"`
	Label string `cbor:"label,omitempty"`
	Value string `cbor:"value"`
}

// String returns crypto.Redacted.
func (Field) String() string { return crypto.Redacted }

// GoString returns crypto.Redacted.
func (Field) GoString() string { return crypto.Redacted }

// Secret is the decrypted content of one item of a secrets vault as the machine uses it: the item id, its title
// (the secret's name, for example PAYMENT_API_KEY) and its fields. It prints as crypto.Redacted.
type Secret struct {
	Item   logs.ID `cbor:"item"`
	Name   string  `cbor:"name"`
	Fields []Field `cbor:"fields"`
}

// String returns crypto.Redacted.
func (Secret) String() string { return crypto.Redacted }

// GoString returns crypto.Redacted.
func (Secret) GoString() string { return crypto.Redacted }

// FromPlain converts a supported, non-deleted item plaintext into a Secret; ok is false for tombstones, items in
// the trash (04 TR-1) and unsupported items, which a machine never interprets (IT-7, IT-9).
func FromPlain(item logs.ID, p *items.Plain) (Secret, bool) {
	if !p.Supported() {
		return Secret{}, false
	}
	if p.IsTombstone() {
		return Secret{}, false
	}
	if p.InTrash() {
		return Secret{}, false
	}
	fs := make([]Field, 0, len(p.Fields))
	for _, f := range p.Fields {
		fs = append(fs, Field{Kind: f.Kind, Label: f.Label, Value: f.Value})
	}
	return Secret{Item: item, Name: p.Title, Fields: fs}, true
}

// valueKinds are the field kinds that hold a secret's value, in order of preference.
var valueKinds = []string{items.KindAPIKey, items.KindPassword, items.KindAPISecret, items.KindHidden,
	items.KindSSHPrivateKey, items.KindPIN, items.KindPassphrase}

// ValueLabel is the field label that marks a secret's value explicitly.
const ValueLabel = "value"

// Value returns the value of a secret: the field labelled ValueLabel, else the first field of the first kind in
// valueKinds, else the first field. ok is false for a secret without fields.
func (s Secret) Value() (string, bool) {
	if f, ok := s.Field(ValueLabel); ok {
		return f.Value, true
	}
	for _, k := range valueKinds {
		for _, f := range s.Fields {
			if f.Kind == k {
				return f.Value, true
			}
		}
	}
	if len(s.Fields) == 0 {
		return "", false
	}
	return s.Fields[0].Value, true
}

// Field returns the first field whose label is name, else the first field whose kind is name.
func (s Secret) Field(name string) (Field, bool) {
	for _, f := range s.Fields {
		if f.Label == name {
			return f, true
		}
	}
	for _, f := range s.Fields {
		if f.Kind == name {
			return f, true
		}
	}
	return Field{}, false
}

// sortedByItem reports whether secrets are sorted strictly by item id.
func sortedByItem(list []Secret) bool {
	for i := 1; i < len(list); i++ {
		if bytes.Compare(list[i-1].Item[:], list[i].Item[:]) >= 0 {
			return false
		}
	}
	return true
}
