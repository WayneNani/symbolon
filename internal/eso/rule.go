package eso

import (
	"strings"

	"github.com/WayneNani/symbolon/core/machine"
)

// Wildcard is the item of a rule that allows a whole vault (KE-8).
const Wildcard = "*"

// Rule is one allow-list entry of a client (KE-8): a reference whose item may be Wildcard (then without field).
type Rule machine.Ref

// ParseRule parses an allow-list rule: symbolon://<vault>/*, symbolon://<vault>/<item> or
// symbolon://<vault>/<item>/<field>.
func ParseRule(s string) (Rule, error) {
	vault, all := strings.CutSuffix(s, "/"+Wildcard)
	if !all {
		r, err := machine.ParseRef(s)
		return Rule(r), err
	}
	r, err := machine.ParseRef(vault + "/x") // any item: only the vault counts
	if err != nil {
		return Rule{}, err
	}
	if r.Field != "" {
		return Rule{}, machine.ErrRef
	}
	return Rule{Vault: r.Vault, Item: Wildcard}, nil
}

// String returns the canonical form of the rule.
func (u Rule) String() string { return machine.Ref(u).String() }

// Allows reports whether the rule allows the reference (KE-8): the same vault, and either the wildcard, or the same
// item with no field in the rule, or the same item and field. Names compare exactly.
func (u Rule) Allows(r machine.Ref) bool {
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
