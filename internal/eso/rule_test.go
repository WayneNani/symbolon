package eso

import (
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/machine"
)

func TestParseRule(t *testing.T) {
	for _, in := range []string{"symbolon://prod/*", "symbolon://prod/DB", "symbolon://prod/DB/user",
		"symbolon://prod/id:0123abcd"} {
		u, err := ParseRule(in)
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if u.String() != in {
			t.Fatalf("%q: %q", in, u.String())
		}
	}
	for _, in := range []string{"symbolon://prod/*/f", "symbolon://*/x", "symbolon://prod/**", "symbolon://prod",
		"symbolon://prod/id:12", "prod/*",
		"symbolon://prod/DB/*"} {
		if _, err := ParseRule(in); !errors.Is(err, machine.ErrRef) {
			t.Fatalf("%q: got %v", in, err)
		}
	}
}

func TestRuleAllows(t *testing.T) {
	ref := func(s string) machine.Ref {
		r, err := machine.ParseRef(s)
		ok(t, err)
		return r
	}
	rule := func(s string) Rule {
		u, err := ParseRule(s)
		ok(t, err)
		return u
	}
	for _, tc := range []struct {
		rule, ref string
		allows    bool
	}{
		{"symbolon://prod/*", "symbolon://prod/DB", true},
		{"symbolon://prod/*", "symbolon://prod/DB/user", true},
		{"symbolon://prod/*", "symbolon://stage/DB", false},
		{"symbolon://prod/*", "symbolon://Prod/DB", false},
		{"symbolon://prod/DB", "symbolon://prod/DB", true},
		{"symbolon://prod/DB", "symbolon://prod/DB/user", true},
		{"symbolon://prod/DB", "symbolon://prod/db", false},
		{"symbolon://prod/DB", "symbolon://prod/DB2", false},
		{"symbolon://prod/DB/user", "symbolon://prod/DB/user", true},
		{"symbolon://prod/DB/user", "symbolon://prod/DB", false},
		{"symbolon://prod/DB/user", "symbolon://prod/DB/password", false},
		{"symbolon://prod/DB/password", "symbolon://prod/DB/user", false},
		{"symbolon://prod/id:0123abcd", "symbolon://prod/id:0123abcd", true},
		{"symbolon://prod/id:0123abcd", "symbolon://prod/id:0123abcdef", false},
	} {
		if got := rule(tc.rule).Allows(ref(tc.ref)); got != tc.allows {
			t.Fatalf("%s allows %s: %v", tc.rule, tc.ref, got)
		}
	}
}
