package machine

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestParseRef(t *testing.T) {
	long := strings.Repeat("a", 128)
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
		{"symbolon://prod/id:" + strings.Repeat("f", 32) + "/x", Ref{Vault: "prod", Item: "id:" + strings.Repeat("f", 32), Field: "x"}},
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
		"symbolon://prod/id:" + strings.Repeat("0", 33), "symbolon://prod/id:", "symbolon://prod/ID:0123abcd",
		"symbolon://" + long + "a/item", "symbolon://prod/" + long + "a", "symbolon://prod/item/" + long + "a",
		"symbolon://p[/item", "symbolon://p`/item", "symbolon://p{/item", "symbolon://p:/item",
		"symbolon://" + strings.Repeat("a/", 1<<14),
	} {
		if _, err := ParseRef(in); !errors.Is(err, ErrRef) {
			t.Fatalf("%.80q: got %v", in, err)
		}
	}
	// The longest reference has 397 bytes (accepted above).
	if n := len("symbolon://" + long + "/" + long + "/" + long); n != 397 {
		t.Fatal(n)
	}
}

// TestSelect: 21 KE-9. By exact name or id prefix; every match is returned.
func TestSelect(t *testing.T) {
	a, b, c := Secret{Name: "twin"}, Secret{Name: "twin"}, Secret{Name: "id:ab"}
	a.Item[0], b.Item[0], c.Item[0] = 0xab, 0xab, 0xcd
	b.Item[15] = 1
	list := []Secret{a, b, c}
	for item, want := range map[string][]Secret{"twin": {a, b}, "other": nil, "ab000000": nil, "id:ab000000": {a, b},
		"id:" + b.Item.String(): {b}, "id:cd000000": {c}, "id:ef000000": nil, "Twin": nil} {
		if got := Select(list, item); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %d secrets, want %d", item, len(got), len(want))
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
		if len(s) > 397 {
			t.Fatal("too long accepted")
		}
		if r.String() != s {
			t.Fatalf("%q prints as %q", s, r.String())
		}
		if strings.ContainsAny(s[len(RefPrefix):], "%@ ?#&=+:\\") {
			if !strings.HasPrefix(r.Item, IDPrefix) {
				t.Fatalf("%q: forbidden character accepted", s)
			}
		}
		again, err := ParseRef(r.String())
		if err != nil || again != r {
			t.Fatalf("%q does not parse again", s)
		}
	})
}
