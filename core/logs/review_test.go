package logs

import (
	"bytes"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
)

// changedKeys returns the keys of the settings that differ.
func changedKeys(s []PolicySetting) []string {
	var out []string
	for _, x := range s {
		if x.Changed() {
			out = append(out, x.Key)
		}
	}
	return out
}

// settingOf returns the only setting with a key.
func settingOf(t *testing.T, s []PolicySetting, key string) PolicySetting {
	t.Helper()
	var out []PolicySetting
	for _, x := range s {
		if x.Key == key {
			out = append(out, x)
		}
	}
	if len(out) != 1 {
		t.Fatalf("%d settings %q in %+v", len(out), key, s)
	}
	return out[0]
}

// policyLeaf is a field of Policy or of a structured value in it, with its path in Go names.
type policyLeaf struct {
	name  string
	field func(p *Policy) reflect.Value
}

// policyLeaves walks a policy type down to its leaves, so that a field added later, at any depth, is a new leaf.
func policyLeaves(t *testing.T, typ reflect.Type, name string, at func(p *Policy) reflect.Value) []policyLeaf {
	t.Helper()
	var out []policyLeaf
	for i := range typ.NumField() {
		f := typ.Field(i)
		if name == "" && f.Name == "Unknown" {
			continue // the unknown keys: TestReviewUnknownKeys
		}
		field := func(p *Policy) reflect.Value { return at(p).Field(i) }
		switch {
		case f.Type.Kind() == reflect.Pointer && f.Type.Elem().Kind() == reflect.Struct:
			out = append(out, policyLeaves(t, f.Type.Elem(), name+f.Name+".",
				func(p *Policy) reflect.Value { return field(p).Elem() })...)
		case f.Type.Kind() == reflect.Struct:
			out = append(out, policyLeaves(t, f.Type, name+f.Name+".", field)...)
		default:
			out = append(out, policyLeaf{name + f.Name, field})
		}
	}
	return out
}

// TestPolicyFieldsComplete (13 QR-5): every field of Policy, nested ones included, has exactly one row in the table of
// settings. A field added to Policy or to a structured value without a row fails here.
func TestPolicyFieldsComplete(t *testing.T) {
	full := func() *Policy {
		p := DefaultPolicy()
		p.IdP = &IdPPolicy{Issuer: "https://a", ClientID: "c", MaxAge: 600, Group: "g"}
		return p
	}
	leaves := policyLeaves(t, reflect.TypeFor[Policy](), "", func(p *Policy) reflect.Value { return reflect.ValueOf(p).Elem() })
	if len(leaves) != len(policyFields) {
		t.Errorf("%d fields, %d rows", len(leaves), len(policyFields))
	}
	seen := map[string]string{}
	for _, l := range leaves {
		p := full()
		switch v := l.field(p); v.Kind() {
		case reflect.String:
			v.SetString(v.String() + "x")
		case reflect.Uint64:
			v.SetUint(v.Uint() + 1)
		case reflect.Bool:
			v.SetBool(!v.Bool())
		default:
			t.Fatalf("Policy.%s has kind %s: extend the table and this test", l.name, v.Kind())
		}
		var rows []string
		for _, f := range policyFields {
			if f.value(p) != f.value(full()) {
				rows = append(rows, f.key)
			}
		}
		if len(rows) != 1 {
			t.Errorf("Policy.%s changes the rows %v, want exactly one", l.name, rows)
			continue
		}
		if other, dup := seen[rows[0]]; dup {
			t.Errorf("Policy.%s and Policy.%s share the row %s", l.name, other, rows[0])
		}
		seen[rows[0]] = l.name
	}
	// Every key a client decodes has a row, and every row belongs to such a key.
	top := map[string]bool{}
	for _, f := range policyFields {
		k, _, _ := strings.Cut(f.key, ".")
		top[k] = true
		if _, ok := policyKeys[k]; !ok {
			t.Errorf("row %s has no policy key", f.key)
		}
	}
	for k := range policyKeys {
		if !top[k] {
			t.Errorf("policy key %s has no row", k)
		}
	}
	want := []string{"share_links", "share_link_max_days", "share_link_max_views", "min_client", "device_storage",
		"ssh_confirm", "breach_check", "export", "admin_access", "icons", "idp.issuer", "idp.client_id", "idp.max_age",
		"idp.group", "optional"}
	if got := PolicyKeys(); !slices.Equal(got, want) {
		t.Fatalf("keys %v", got)
	}
}

// TestComparePolicies: every setting is listed with its value before and after, in the order of the table.
func TestComparePolicies(t *testing.T) {
	from, to := DefaultPolicy(), DefaultPolicy()
	to.Icons, to.MinClient, to.Export = IconsForbid, 2, false
	to.IdP = &IdPPolicy{Issuer: "https://idp.example", ClientID: "none", MaxAge: 7200, Group: "a\u200bb"}
	a, b := from.Body(), to.Body()
	got, err := ComparePolicies(&a, &b)
	ok0(t, err)
	var keys []string
	for _, s := range got {
		keys = append(keys, s.Key)
		if !s.Known {
			t.Error("unknown", s.Key)
		}
	}
	if !slices.Equal(keys, PolicyKeys()) {
		t.Fatalf("keys %v", keys)
	}
	if c := changedKeys(got); !slices.Equal(c, []string{"min_client", "export", "icons", "idp.issuer", "idp.client_id",
		"idp.max_age", "idp.group"}) {
		t.Fatalf("changed %v", c)
	}
	for key, want := range map[string][2]string{"icons": {"allow", "forbid"}, "min_client": {"1", "2"},
		"export": {"true", "false"}, "idp.issuer": {"none", "https://idp.example"}, "idp.client_id": {"none", `"none"`},
		"idp.max_age": {"none", "7200"}, "idp.group": {"none", `"a\u200bb"`}, "share_links": {"allow", "allow"},
		"optional": {"icons", "icons"}} {
		if s := settingOf(t, got, key); s.Old.String() != want[0] || s.New.String() != want[1] {
			t.Errorf("%s: %s -> %s, want %v", key, s.Old, s.New, want)
		}
	}
	// A body that leaves a key out has its default.
	empty := policyEntryBody(t, nil)
	same, err := ComparePolicies(&empty, &a)
	ok0(t, err)
	if c := changedKeys(same); c != nil {
		t.Fatalf("defaults changed %v", c)
	}
	for _, bad := range []SetPolicyBody{{}, policyEntryBody(t, map[string]any{"export": "yes"})} {
		_, err = ComparePolicies(&bad, &a)
		wantRule(t, err, ErrMalformed, "")
		_, err = ComparePolicies(&a, &bad)
		wantRule(t, err, ErrMalformed, "")
	}
	if v := textValue(ShareLinksPassword).String(); v != "password" {
		t.Fatal("a text after none in the alphabet:", v)
	}
	if v := (PolicyValue{Set: true}).String(); v != `""` {
		t.Fatal("empty text", v)
	}
}

// TestReviewUnknownKeys (13 PO-4, QR-5): keys this client does not know are listed with their values before and
// after, optional or not, and nothing in them reaches the display unescaped.
func TestReviewUnknownKeys(t *testing.T) {
	from := policyEntryBody(t, map[string]any{"gone": true, "kept": uint64(7), "same": "s"}, "gone")
	to := policyEntryBody(t, map[string]any{"kept": "x\x1b[2J", "same": "s", "new": []uint64{1}, "\u202ekey, x": false,
		"icons": "allow"}, "new", "\u202ekey, x")
	got, err := ComparePolicies(&from, &to)
	ok0(t, err)
	quoted := `"\u202ekey, x"`
	if c := changedKeys(got); !slices.Equal(c, []string{"gone", "kept", "new", quoted, "optional"}) {
		t.Fatalf("changed %v", c)
	}
	for key, want := range map[string][2]string{"gone": {"true", "none"}, "kept": {"7", `"x\x1b[2J"`},
		"same": {`"s"`, `"s"`}, "new": {"none", "CBOR 8101"}, quoted: {"none", "false"},
		"optional": {"gone, icons", "new, " + quoted}} {
		s := settingOf(t, got, key)
		if s.Old.String() != want[0] || s.New.String() != want[1] {
			t.Errorf("%s: %s -> %s, want %v", key, s.Old, s.New, want)
		}
		if s.Known != (key == "optional") {
			t.Errorf("%s: known %v", key, s.Known)
		}
	}
	// A long value is shown as its length and hash: two long values that differ are still a change.
	long := func(n int, fill byte) RawCBOR {
		b, err := cbor.Marshal(bytes.Repeat([]byte{fill}, n))
		ok0(t, err)
		return b
	}
	at, over := long(maxShownValue-2, 1), long(maxShownValue-1, 1)
	if len(at) != maxShownValue || len(over) != maxShownValue+1 {
		t.Fatal("lengths", len(at), len(over))
	}
	if v := rawValue(at).String(); !strings.HasPrefix(v, "CBOR 58fe01") {
		t.Fatal("at the bound:", v)
	}
	if v := rawValue(over).String(); v != "257 bytes, SHA-256 "+HashOf(over).String() {
		t.Fatal("over the bound:", v)
	}
	if rawValue(over) == rawValue(long(maxShownValue-1, 2)) {
		t.Fatal("two long values look the same")
	}
	// The optional keys are sorted with icons among them, and each is escaped on its own.
	opt := SetPolicyBody{Optional: []string{"a\n", "a b", "a,b", "x"}}
	if v := optionalValue(&opt).String(); v != `"a\n", "a b", "a,b", icons, x` {
		t.Fatal("optional", v)
	}
	// Without any optional key the setting is none.
	none := policyEntryBody(t, map[string]any{"icons": "allow"})
	got, err = ComparePolicies(&none, &none)
	ok0(t, err)
	if s := settingOf(t, got, PolicyOptional); s.Old.String() != "none" {
		t.Fatal("optional", s.Old)
	}
}

func TestPrintable(t *testing.T) {
	for in, want := range map[string]string{"": "", "a b": "a b", "Grüße 1": "Grüße 1", " a": `" a"`, "a ": `"a "`,
		`a"b`: `"a\"b"`, `a\b`: `"a\\b"`, "a\u200bb": `"a\u200bb"`, "a\x07": `"a\a"`, "a\xff": `"a\xff"`,
		" \xff": `" \xff"`, "\"\n.": `"\"\n."`} {
		if got := Printable(in); got != want {
			t.Errorf("%q: %s, want %s", in, got, want)
		}
	}
}

// TestReview (03 QU-4): each quorum change is decoded with the state at its base, which is not the head any more.
func TestReview(t *testing.T) {
	w := teamOrg(t)
	pol := DefaultPolicy()
	pol.Icons = IconsForbid
	w.entries = append(w.entries, w.quorum(TypeSetPolicy, pol.Body(), 7, "alice", "bob"))
	bob, dave, eve := w.accts["bob"].id, w.accts["dave"].id, w.accts["eve"]
	next := DefaultPolicy()
	next.Export = false
	role := proposalAt(w, TypeSetRole, OrgSetRoleBody{Member: dave, Role: OrgAdmin}, 9)
	remove := proposalAt(w, TypeRemoveMember, RemoveMemberBody{Member: bob}, 9)
	add := proposalAt(w, TypeAddMember, AddMemberBody{Member: eve.ref(), Role: OrgAdmin}, 9)
	thr := proposalAt(w, TypeSetThreshold, SetThresholdBody{Threshold: 3}, 9)
	set := proposalAt(w, TypeSetPolicy, next.Body(), 9)
	abandoned := LogRef{Seq: 2, Hash: Hash{4}}
	fork := proposalAt(w, TypeResolveFork, ResolveForkBody{Abandoned: abandoned}, 9)
	// The log goes on: the values before the change stay those of the base.
	w.entries = append(w.entries,
		w.quorum(TypeSetThreshold, SetThresholdBody{Threshold: 1}, 10, "alice", "bob"))
	w.entries = append(w.entries, w.quorum(TypeSetPolicy, DefaultPolicy().Body(), 11, "alice"))
	w.entries = append(w.entries, w.quorum(TypeSetRole, OrgSetRoleBody{Member: bob, Role: OrgMember}, 12, "alice"))
	o := w.org()
	for _, c := range []struct {
		p    *Proposal
		want Review
	}{
		{role, Review{Member: dave, OldRole: OrgMember, NewRole: OrgAdmin}},
		{remove, Review{Member: bob, OldRole: OrgAdmin}},
		{add, Review{Member: eve.id, NewRole: OrgAdmin, Genesis: eve.ref().Genesis}},
		{thr, Review{OldThreshold: 2, NewThreshold: 3}},
		{fork, Review{Abandoned: abandoned}},
	} {
		c.want.Type = c.p.Type
		got, err := o.Review(c.p)
		ok0(t, err)
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %+v, want %+v", c.p.Type, got, c.want)
		}
	}
	got, err := o.Review(set)
	ok0(t, err)
	if c := changedKeys(got.Settings); got.Type != TypeSetPolicy || !slices.Equal(c, []string{"export", "icons"}) {
		t.Fatalf("%s changes %v", got.Type, c)
	}
	change, err := o.PolicyChange(pol)
	ok0(t, err)
	if c := changedKeys(change); !slices.Equal(c, []string{"icons"}) {
		t.Fatalf("change against the head %v", c)
	}
	// The settings of the head are the values before and after.
	cur := o.PolicySettings()
	if changedKeys(cur) != nil || settingOf(t, cur, "icons").New.String() != "allow" {
		t.Fatalf("settings %+v", cur)
	}
}

// TestReviewRefused (03 QU-4): what cannot be decoded in full is an error, never a partial review.
func TestReviewRefused(t *testing.T) {
	w := teamOrg(t)
	o := w.org()
	raw := func(typ string, body any) *Proposal { return proposalAt(w, typ, body, 9) }
	moved := func(ref LogRef) *Proposal {
		p := raw(TypeSetThreshold, SetThresholdBody{Threshold: 1})
		p.Base = ref
		return p
	}
	extra := map[string]any{"threshold": 1, "extra": 1}
	eve := w.accts["eve"].ref()
	cases := []struct {
		name string
		p    *Proposal
		err  error
		rule string
	}{
		{"base_ahead", moved(LogRef{Seq: o.Len()}), ErrRollback, "FR-2"},
		{"base_other", moved(LogRef{Seq: 1, Hash: Hash{1}}), ErrFork, "FR-2"},
		{"plain_type", raw(TypeAnchor, AnchorBody{}), ErrNotSupported, "QU-4"},
		{"unknown_type", raw("x-new", AnchorBody{}), ErrNotSupported, "QU-4"},
		{"ca_cert", raw(TypeAddMember, AddMemberBody{Member: eve, Role: OrgAdmin, CACert: []byte{1}}), ErrNotSupported,
			"PN-5"},
		{"policy_value", raw(TypeSetPolicy, policyEntryBody(t, map[string]any{"icons": "x"})), ErrMalformed, "PO-3"},
	}
	// A body that is complete but for an unknown member does not decode either.
	complete := map[string]any{"policy": map[string]any{}, "optional": []string{}, "extra": 1}
	member := map[string]any{"member": eve, "role": OrgAdmin, "ca_cert": []byte{1}, "extra": 1}
	for _, p := range []*Proposal{raw(TypeSetPolicy, complete), raw(TypeAddMember, member)} {
		_, err := o.Review(p)
		wantRule(t, err, ErrMalformed, "LV-3")
	}
	// Nor does one that is complete but not canonical: the decoder has filled all of it before it refuses.
	unordered := func(typ string, keys []string, values ...any) *Proposal {
		b := []byte{0xa0 | byte(len(keys))}
		for i, k := range keys {
			b = append(append(b, mustMarshal(k)...), mustMarshal(values[i])...)
		}
		return raw(typ, RawCBOR(b))
	}
	for _, p := range []*Proposal{
		unordered(TypeSetPolicy, []string{"optional", "policy"}, []string{}, map[string]any{"export": false}),
		unordered(TypeAddMember, []string{"ca_cert", "member", "role"}, []byte{1}, eve, OrgAdmin),
	} {
		_, err := o.Review(p)
		wantRule(t, err, ErrMalformed, "LV-3")
	}
	for _, typ := range []string{TypeSetRole, TypeRemoveMember, TypeAddMember, TypeSetThreshold, TypeSetPolicy,
		TypeResolveFork} {
		cases = append(cases, struct {
			name string
			p    *Proposal
			err  error
			rule string
		}{typ + "_extra_key", raw(typ, extra), ErrMalformed, "LV-3"})
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := o.Review(c.p)
			wantRule(t, err, c.err, c.rule)
			if !reflect.DeepEqual(got, Review{}) {
				t.Fatalf("partial review %+v", got)
			}
		})
	}
}
