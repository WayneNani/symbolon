package machine

import (
	"regexp"
	"strings"
)

// The parts of a reference symbolon://<vault>/<item>[/<field>] (21 KE-7).
const (
	RefPrefix = "symbolon://"
	// IDPrefix marks an item given by a prefix of its id.
	IDPrefix = "id:"
)

// refGrammar is the grammar of 21 KE-7. A name holds no ":", so an item is either a name or an id prefix. The longest
// match has 397 bytes, and matching stops at the first byte outside the grammar, however long the input is.
var refGrammar = func() *regexp.Regexp {
	const name = `[A-Za-z0-9][A-Za-z0-9._-]{0,127}`
	return regexp.MustCompile(`^` + RefPrefix + `(` + name + `)/(` + name + `|` + IDPrefix + `[0-9a-f]{8,32})(?:/(` + name + `))?$`)
}()

// Ref is a parsed reference. Field is empty for the item's value.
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

// ParseRef parses a reference of 21 KE-7 (22 BR-2). Anything outside the grammar is ErrRef.
func ParseRef(s string) (Ref, error) {
	m := refGrammar.FindStringSubmatch(s)
	if m == nil {
		return Ref{}, ErrRef
	}
	return Ref{Vault: m[1], Item: m[2], Field: m[3]}, nil
}

// Select returns the secrets that the item of a reference names (21 KE-9): by exact name, or after IDPrefix by the
// prefix of the item id in lowercase hex. More than one match is the caller's error, never the first one found.
func Select(list []Secret, item string) []Secret {
	var found []Secret
	prefix, byID := strings.CutPrefix(item, IDPrefix)
	for _, s := range list {
		match := s.Name == item
		if byID {
			match = strings.HasPrefix(s.Item.String(), prefix)
		}
		if match {
			found = append(found, s)
		}
	}
	return found
}
