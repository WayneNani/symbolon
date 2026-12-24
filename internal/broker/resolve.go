package broker

import (
	"slices"

	"github.com/WayneNani/symbolon/core/machine"
)

// Resolved is one value a reference selected: the item, the field (its kind matters for BR-13) and the value.
type Resolved struct {
	Item  machine.Secret
	Kind  string
	Value string
}

// resolve selects the reference's item among the secrets of its vault, like `symbolon read` (21 KE-9): by exact
// title or id prefix; more than one match or none is ErrUpstream. With a field: the first field with that label,
// else of that kind; without: the item's value.
func resolve(secrets []machine.Secret, r machine.Ref) (Resolved, error) {
	hit := machine.Select(secrets, r.Item)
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
