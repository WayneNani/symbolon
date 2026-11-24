package eso

import "strings"

// RefPrefix starts every reference (konzept §8.1).
const RefPrefix = "symbolon://"

// maxName bounds a vault, item or field name (KE-7).
const maxName = 128

// MaxRef bounds a reference or rule in bytes: the prefix and three names with their separators (KE-7). It is
// checked before the reference is split, so an oversized input allocates nothing.
const MaxRef = len(RefPrefix) + 3*maxName + 2

// idPrefix marks an item given by its id prefix; minID and maxID bound the hex digits (KE-7).
const (
	idPrefix = "id:"
	minID    = 8
	maxID    = 32
)

// Wildcard is the item of a rule that allows a whole vault (KE-8).
const Wildcard = "*"

// Ref is a parsed reference symbolon://<vault>/<item>[/<field>] (KE-7). Field is empty for the item's value.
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

// ParseRef parses a reference of KE-7. Anything outside the grammar is ErrRef.
func ParseRef(s string) (Ref, error) { return parse(s, false) }

// Rule is one allow-list entry of a client (KE-8): a reference whose item may be Wildcard (then without field).
type Rule Ref

// ParseRule parses an allow-list rule: symbolon://<vault>/*, symbolon://<vault>/<item> or
// symbolon://<vault>/<item>/<field>.
func ParseRule(s string) (Rule, error) {
	r, err := parse(s, true)
	return Rule(r), err
}

// String returns the canonical form of the rule.
func (u Rule) String() string { return Ref(u).String() }

// Allows reports whether the rule allows the reference (KE-8): the same vault, and either the wildcard, or the same
// item with no field in the rule, or the same item and field. Names compare exactly.
func (u Rule) Allows(r Ref) bool {
	if u.Vault != r.Vault {
		return false
	}
	if u.Item == Wildcard {
		return true
	}
	if u.Item != r.Item {
		return false
	}
	if u.Field == "" {
		return true
	}
	return u.Field == r.Field
}

// parse splits a reference into two or three segments and checks them; with wildcard the item may be Wildcard
// (then without field).
func parse(s string, wildcard bool) (Ref, error) {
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
		if !name(r.Field) {
			return Ref{}, ErrRef
		}
	default:
		return Ref{}, ErrRef
	}
	r.Vault, r.Item = parts[0], parts[1]
	if !name(r.Vault) {
		return Ref{}, ErrRef
	}
	if r.Item != Wildcard {
		if !item(r.Item) {
			return Ref{}, ErrRef
		}
		return r, nil
	}
	if !wildcard {
		return Ref{}, ErrRef
	}
	if r.Field != "" {
		return Ref{}, ErrRef
	}
	return r, nil
}

// item reports whether s is an item of KE-7: a name, or "id:" with 8…32 lowercase hex digits.
func item(s string) bool {
	hex, ok := strings.CutPrefix(s, idPrefix)
	if !ok {
		return name(s)
	}
	if len(hex) < minID {
		return false
	}
	if len(hex) > maxID {
		return false
	}
	for i := range len(hex) {
		if !lowerHex(hex[i]) {
			return false
		}
	}
	return true
}

// name reports whether s matches [A-Za-z0-9][A-Za-z0-9._-]{0,127}.
func name(s string) bool {
	if s == "" {
		return false
	}
	if len(s) > maxName {
		return false
	}
	if !alnum(s[0]) {
		return false
	}
	for i := range len(s) {
		if !nameByte(s[i]) {
			return false
		}
	}
	return true
}

func nameByte(c byte) bool {
	if alnum(c) {
		return true
	}
	switch c {
	case '.', '_', '-':
		return true
	}
	return false
}

func alnum(c byte) bool {
	if lowerAlnum(c) {
		return true
	}
	return in(c, 'A', 'Z')
}

func lowerHex(c byte) bool {
	if in(c, '0', '9') {
		return true
	}
	return in(c, 'a', 'f')
}

// in reports whether lo <= c <= hi.
func in(c, lo, hi byte) bool {
	if c < lo {
		return false
	}
	return c <= hi
}
