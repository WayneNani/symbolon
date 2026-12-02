package logs

import (
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
)

// relabel returns e with format version v, signed again by name's current identity (the version is signed).
func (w *world) relabel(e *Entry, v uint64, name string) *Entry {
	out := e.WithSigs(nil)
	out.V = v
	return out.Sign(w.accts[name].identity())
}

// TestEntryVersions (EV-1, EV-2, OI-154): writers give an entry the lowest version that defines it; a reader stops
// at an entry above its version with ErrUnsupportedVersion ("update needed"), and at an entry whose known version
// does not define it with ErrMalformed (an integrity failure: the writer claimed a version the reader knows).
func TestEntryVersions(t *testing.T) {
	const tm = 1000
	_, vw := orgVault(t)
	temp := vw.grantBody("carol", RoleRead, 0)
	temp.Until = tm + 3600
	timed := vw.timed(TypeGrant, temp, "bob", tm)
	plain := vw.draft(TypeGrant, vw.grantBody("carol", RoleRead, 0), "bob")
	req := Hash{0x51}
	answer := vw.grantBody("carol", RoleRead, 0)
	answer.Request = &req
	answered := vw.draft(TypeGrant, answer, "bob")
	setup := vw.draft(TypeBreakGlass, vw.setup("carol", RoleRead, 3600, 3600), "bob")
	if timed.V != 2 || answered.V != 2 || setup.V != 2 || plain.V != BaseVersion {
		t.Fatalf("written versions: %d %d %d %d", timed.V, answered.V, setup.V, plain.V)
	}
	v := vw.vault()
	for _, e := range []*Entry{timed, answered, setup} {
		wantRule(t, v.Append(vw.relabel(e, BaseVersion, "bob")), ErrMalformed, "EV-2")
	}
	wantRule(t, v.Append(vw.relabel(plain, Version+1, "bob")), ErrUnsupportedVersion, "LV-1")
	wantRule(t, v.Append(vw.relabel(plain, 0, "bob")), ErrUnsupportedVersion, "LV-1")
	// A higher known version than needed is valid (EV-1 names the lowest; a forced migration writes more, EV-4).
	ok0(t, v.Append(vw.relabel(plain, Version, "bob")))
	// What a later version adds is ErrUnsupportedVersion before the strict decoding sees an unknown key.
	b, err := cbor.Marshal(withExtra(t, temp))
	ok0(t, err)
	later := timed.WithSigs(nil)
	later.V, later.Body = Version+1, b
	_, err = Decode(later.Sign(vw.accts["bob"].identity()).Encode())
	wantRule(t, err, ErrUnsupportedVersion, "LV-1")
	// Under a version the reader implements, the same unknown key is malformed (LV-3).
	later.V = Version
	wantRule(t, vw.vault().Append(later.Sign(vw.accts["bob"].identity())), ErrMalformed, "LV-3")
}

// TestRequiredVersion: additions apply only to their log kind and type; a key addition only with the key; a body
// that is not a map needs the base version (its schema rejects it).
func TestRequiredVersion(t *testing.T) {
	until := map[any]any{"until": uint64(1)}
	cases := []struct {
		name string
		k    Kind
		typ  string
		body any
		want uint64
	}{
		{"key", KindVault, TypeGrant, until, 2},
		{"no_key", KindVault, TypeGrant, map[any]any{"role": "read"}, BaseVersion},
		{"other_kind", KindOrg, TypeGrant, until, BaseVersion},
		{"other_type", KindVault, TypeSetRole, until, BaseVersion},
		{"type", KindVault, TypeEndBreakGlass, map[any]any{}, 2},
		{"type_other_kind", KindAccount, TypeEndBreakGlass, map[any]any{}, BaseVersion},
		{"not_a_map", KindVault, TypeGrant, []any{"until"}, BaseVersion},
		{"lower_type", KindVault, TypeAnchor, until, BaseVersion},
		{"later_kind", Kind("zone"), TypeGrant, until, BaseVersion},
		{"type_with_empty_key", KindVault, TypeBreakGlass, map[any]any{"": uint64(1)}, 2},
	}
	for _, c := range cases {
		if got := requiredVersion(c.k, c.typ, c.body); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
	// A version found in an encoding that does not decode is not used: the entry is malformed.
	trailing, err := cbor.Marshal(map[string]any{"v": Version + 1})
	ok0(t, err)
	if _, err := Decode(append(trailing, 0)); !errors.Is(err, ErrMalformed) {
		t.Fatalf("trailing data: %v", err)
	}
	if entryVersion(KindVault, TypeGrant, []byte{0xff}) != BaseVersion {
		t.Fatal("a body that does not decode")
	}
}
