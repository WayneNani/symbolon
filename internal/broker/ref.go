package broker

import (
	"slices"
	"strings"

	"github.com/WayneNani/symbolon/core/machine"
)

// RefPrefix starts every reference (BR-2, 21 KE-7).
const RefPrefix = "symbolon://"

// Bounds of references (BR-2, 21 KE-7).
const (
	maxName = 128
	// MaxRef bounds a reference: the prefix and three names with their separators.
	MaxRef   = len(RefPrefix) + 3*maxName + 2
	idPrefix = "id:"
	minID    = 8
	maxID    = 32
)

// Name alphabets.
const (
	alnumAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	nameAlphabet  = alnumAlphabet + "._-"
	hexAlphabet   = "0123456789abcdef"
)

// Ref is a parsed reference symbolon://<vault>/<item>[/<field>] (BR-2). Field is empty for the item's value.
type Ref struct {
	Vault string
	Item  string
	Field string
}

// String returns the canonical form of the reference.
func (r Ref) String() string {
	s := RefPrefix + r.Vault + "/" + r.Item
	if r.Field != "" {
		s += "/" + r.Field
	}
	return s
}

// SameItem reports whether two references name the same item text in the same vault (the field is ignored).
func (r Ref) SameItem(o Ref) bool { return r.Vault+"/"+r.Item == o.Vault+"/"+o.Item }

// ParseRef parses a reference of BR-2 (the grammar of 21 KE-7). Anything else is ErrRef.
func ParseRef(s string) (Ref, error) {
	if len(s) > MaxRef {
		return Ref{}, ErrRef
	}
	rest, ok := strings.CutPrefix(s, RefPrefix)
	if !ok {
		return Ref{}, ErrRef
	}
	parts := strings.Split(rest, "/")
	r := Ref{}
	switch len(parts) {
	case 2:
	case 3:
		r.Field = parts[2]
		if !refName(r.Field) {
			return Ref{}, ErrRef
		}
	default:
		return Ref{}, ErrRef
	}
	r.Vault, r.Item = parts[0], parts[1]
	if !refName(r.Vault) {
		return Ref{}, ErrRef
	}
	if !refItem(r.Item) {
		return Ref{}, ErrRef
	}
	return r, nil
}

// refItem reports whether s is a name or "id:" with 8…32 lowercase hex digits.
func refItem(s string) bool {
	hex, ok := strings.CutPrefix(s, idPrefix)
	if !ok {
		return refName(s)
	}
	if len(hex) < minID {
		return false
	}
	if len(hex) > maxID {
		return false
	}
	return inAlphabet(hex, hexAlphabet)
}

// refName reports whether s matches [A-Za-z0-9][A-Za-z0-9._-]{0,127}.
func refName(s string) bool {
	if len(s) > maxName {
		return false
	}
	if !inAlphabet(s, nameAlphabet) {
		return false
	}
	return strings.IndexByte(alnumAlphabet, s[0]) >= 0
}

// Resolved is one value a reference selected: the item, the field (its kind matters for BR-13) and the value.
type Resolved struct {
	Item  machine.Secret
	Kind  string
	Value string
}

// resolve selects the reference's item among the secrets of its vault, like `symbolon read` (21 KE-9): by exact
// title or id prefix; more than one match or none is ErrUpstream. With a field: the first field with that label,
// else of that kind; without: the item's value.
func resolve(secrets []machine.Secret, r Ref) (Resolved, error) {
	var hit []machine.Secret
	for _, s := range secrets {
		if matchItem(s, r.Item) {
			hit = append(hit, s)
		}
	}
	if len(hit) != 1 {
		return Resolved{}, errUpstream("reference %s matches %d items", r, len(hit))
	}
	s := hit[0]
	if r.Field != "" {
		f, ok := s.Field(r.Field)
		if !ok {
			return Resolved{}, errUpstream("reference %s: no such field", r)
		}
		return Resolved{Item: s, Kind: f.Kind, Value: f.Value}, nil
	}
	v, ok := s.Value()
	if !ok {
		return Resolved{}, errUpstream("reference %s: the item has no value", r)
	}
	return Resolved{Item: s, Kind: kindOf(s, v), Value: v}, nil
}

// kindOf returns the kind of the first field of s whose value is v (the field Value chose, so there is one).
func kindOf(s machine.Secret, v string) string {
	i := slices.IndexFunc(s.Fields, func(f machine.Field) bool { return f.Value == v })
	return s.Fields[i].Kind
}

func matchItem(s machine.Secret, item string) bool {
	hex, ok := strings.CutPrefix(item, idPrefix)
	if !ok {
		return s.Name == item
	}
	return strings.HasPrefix(s.Item.String(), hex)
}
