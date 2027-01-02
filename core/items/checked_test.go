package items

import "testing"

// TestRule_IT18_Checked: an account has checked what it wrote unless the revision says that it only took the content over. The
// mark passes on, every type but agent records and tombstones has it, and two contents are the same with and without it.
func TestRule_IT18_Checked(t *testing.T) {
	f := newFixture(t)
	me, other := f.authorA.Account, ID{1}
	open := func(p *Plain) *Revision {
		t.Helper()
		rev, err := openBlob(f.reader, f.vault, f.seal(t, randomID(), 0, p).Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return rev
	}
	own, marked := open(login("a")), login("a")
	marked.Unchecked = true
	taken := open(marked)
	text := open(&Plain{Type: TypeNote, Title: "unchecked"})
	odd, err := openBlob(f.reader, f.vault, f.sealPadded(t, randomID(), must(Pad([]byte("unchecked")))))
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		rev     *Revision
		account ID
		checked bool
	}{
		"own":                {own, me, true},
		"taken over":         {taken, me, false},
		"of another":         {own, other, false},
		"of another, marked": {taken, other, false},
		"only a word":        {text, me, true},
		"outside the schema": {odd, me, true}, // no value to release
	} {
		if c.rev.CheckedBy(c.account) != c.checked {
			t.Errorf("%s: checked %v", name, !c.checked)
		}
		for typ := range typeSpecs {
			p := &Plain{Type: typ}
			p.TakenFrom(c.rev, c.account)
			if want := !c.checked && typ != TypeAgent && typ != TypeTombstone; p.Unchecked != want {
				t.Errorf("%s: %s is marked: %v", name, typ, p.Unchecked)
			}
		}
	}
	marked.TakenFrom(own, me)
	if !marked.Unchecked {
		t.Error("the mark is lost")
	}
	if !own.SameContent(taken) || !taken.SameContent(own) || !text.SameContent(text) || !odd.SameContent(odd) || taken.SameContent(text) {
		t.Error("same content")
	}
	if _, err := ParsePlain(encode(t, map[string]any{"type": TypeLogin, "unchecked": false})); err == nil {
		t.Error("an encoded false is not canonical (IT-10)")
	}
}
