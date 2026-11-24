package eso

import (
	"errors"
	"strings"
	"testing"
)

func TestParseRef(t *testing.T) {
	long := strings.Repeat("a", maxName)
	for _, tc := range []struct {
		in   string
		want Ref
	}{
		{"symbolon://prod/DB_PASSWORD", Ref{Vault: "prod", Item: "DB_PASSWORD"}},
		{"symbolon://prod/db.password/user", Ref{Vault: "prod", Item: "db.password", Field: "user"}},
		{"symbolon://P-1/Z9_x.y-z/F", Ref{Vault: "P-1", Item: "Z9_x.y-z", Field: "F"}},
		{"symbolon://prod/id:0123abcd", Ref{Vault: "prod", Item: "id:0123abcd"}},
		{"symbolon://aA0zZ9/id:0123456789abcdef/f", Ref{Vault: "aA0zZ9", Item: "id:0123456789abcdef", Field: "f"}},
		{"symbolon://Z/0/a", Ref{Vault: "Z", Item: "0", Field: "a"}},
		{"symbolon://prod/id:" + strings.Repeat("f", maxID) + "/x", Ref{Vault: "prod", Item: "id:" + strings.Repeat("f", maxID), Field: "x"}},
		{"symbolon://" + long + "/" + long + "/" + long, Ref{Vault: long, Item: long, Field: long}},
	} {
		got, err := ParseRef(tc.in)
		if err != nil {
			t.Fatalf("%q: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("%q: got %+v", tc.in, got)
		}
		if got.String() != tc.in {
			t.Fatalf("%q: String() = %q", tc.in, got.String())
		}
	}
	for _, in := range []string{
		"", "symbolon://", "symbolon://prod", "symbolon://prod/", "symbolon:///item", "symbolon://prod//f",
		"symbolon://prod/item/", "symbolon://prod/item/f/g", "Symbolon://prod/item", " symbolon://prod/item",
		"symbolon://prod/item ", "symbolon://prod/it em", "symbolon://prod/item@3", "symbolon://prod/%41",
		"symbolon://prod/../etc", "symbolon://prod/.hidden", "symbolon://-prod/item", "symbolon://prod/_x",
		"symbolon://prod/item/.f", "symbolon://prod/ité", "symbolon://prod/it\x00em", "symbolon://prod/it\nem",
		"symbolon://prod/*", "symbolon://prod/item&x=1", "symbolon://prod/item#f", "symbolon://prod/item?x",
		"symbolon://prod/id:0123abc", "symbolon://prod/id:0123ABCD", "symbolon://prod/id:0123abcg",
		"symbolon://prod/id:" + strings.Repeat("0", maxID+1), "symbolon://prod/id:", "symbolon://prod/ID:0123abcd",
		"symbolon://" + long + "a/item", "symbolon://prod/" + long + "a", "symbolon://prod/item/" + long + "a",
		"symbolon://p[/item", "symbolon://p`/item", "symbolon://p{/item", "symbolon://p:/item",
		"symbolon://" + strings.Repeat("a/", 300),
	} {
		if _, err := ParseRef(in); !errors.Is(err, ErrRef) {
			t.Fatalf("%q: got %v", in, err)
		}
	}
	// The longest reference has exactly MaxRef bytes (accepted above); an oversized input is rejected before it is
	// split, without allocating.
	if len("symbolon://"+long+"/"+long+"/"+long) != MaxRef {
		t.Fatal("MaxRef is not the longest reference")
	}
	huge := RefPrefix + strings.Repeat("a/", 1<<14)
	if a := testing.AllocsPerRun(10, func() { _, _ = ParseRef(huge) }); a != 0 {
		t.Fatalf("oversized reference allocates %v times", a)
	}
}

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
		"symbolon://prod/id:12", "prod/*"} {
		if _, err := ParseRule(in); !errors.Is(err, ErrRef) {
			t.Fatalf("%q: got %v", in, err)
		}
	}
}

func TestRuleAllows(t *testing.T) {
	ref := func(s string) Ref {
		r, err := ParseRef(s)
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

// FuzzParseRef: ParseRef never panics, accepts only references within the grammar's limits, and an accepted
// reference prints as its input and parses again to the same value.
func FuzzParseRef(f *testing.F) {
	for _, s := range []string{"symbolon://prod/DB", "symbolon://prod/DB/user", "symbolon://prod/id:0123abcd",
		"symbolon://prod/*", "symbolon://prod/../x", "symbolon://prod/a%2Fb", "symbolon://a/b/c/d", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		r, err := ParseRef(s)
		if err != nil {
			if !errors.Is(err, ErrRef) {
				t.Fatalf("error %v", err)
			}
			return
		}
		if len(s) > MaxRef {
			t.Fatal("too long accepted")
		}
		if r.String() != s {
			t.Fatalf("%q prints as %q", s, r.String())
		}
		if strings.ContainsAny(s[len(RefPrefix):], "%@ ?#&=+:\\") {
			if !strings.HasPrefix(r.Item, idPrefix) {
				t.Fatalf("%q: forbidden character accepted", s)
			}
		}
		again, err := ParseRef(r.String())
		if err != nil || again != r {
			t.Fatalf("%q does not parse again", s)
		}
	})
}
