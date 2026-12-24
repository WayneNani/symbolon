package tlog

import (
	"errors"
	"testing"
)

// tree is a test tree: the encoded leaves and their hashes.
type tree struct {
	enc    [][]byte
	hashes []Hash
}

func (tr *tree) add(l Leaf) {
	tr.enc = append(tr.enc, l.Encode())
	tr.hashes = append(tr.hashes, l.Hash())
}

func (tr *tree) head(n int) Checkpoint { return Checkpoint{Size: uint64(n), Root: Root(tr.hashes[:n])} }

func entry(b byte) Hash { return Hash{b, 0xab} }

func extend(t *testing.T, v View, tr *tree, n int) View {
	t.Helper()
	out, err := v.Extend(tr.head(n), tr.enc[v.Size:n])
	if err != nil {
		t.Fatal(err)
	}
	if err := out.Check(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestViewExtend(t *testing.T) {
	a, b := Tag(acct(1)), Tag(acct(2))
	var tr tree
	tr.add(Leaf{V: 1, Account: a, Seq: 0, Entry: entry(1)})
	tr.add(Leaf{V: 1, Account: b, Seq: 0, Entry: entry(2)})
	tr.add(Leaf{V: 1, Account: a, Seq: 1, Entry: entry(3)})
	tr.add(Leaf{V: 1, Account: b, Seq: 1, Entry: entry(4)})
	tr.add(Leaf{V: 1, Account: a, Seq: 2, Entry: entry(5)})

	v := NewView()
	if err := v.Check(); err != nil {
		t.Fatal(err)
	}
	step := extend(t, extend(t, v, &tr, 2), &tr, 5)
	once := extend(t, v, &tr, 5)
	if step.Root != once.Root || step.Size != 5 || len(step.Tags) != 2 {
		t.Fatal("incremental and one-shot views differ")
	}
	if v.Size != 0 || len(v.Tags) != 0 {
		t.Fatal("Extend changed its receiver")
	}
	got, last, ok := step.Logged(a)
	if !ok || last != 4 || len(got) != 3 || got[2] != entry(5) {
		t.Fatalf("logged a: %v %d %v", ok, last, got)
	}
	if _, _, ok := step.Logged(Tag(acct(3))); ok {
		t.Fatal("unknown tag")
	}
	// The same size again is accepted unchanged; an empty extension of the empty view too.
	same, err := step.Extend(tr.head(5), nil)
	if err != nil || same.Root != step.Root {
		t.Fatalf("same head: %v", err)
	}
	if _, err := v.Extend(Checkpoint{Size: 0, Root: EmptyRoot()}, nil); err != nil {
		t.Fatal(err)
	}
}

func TestViewExtendRejects(t *testing.T) {
	a := Tag(acct(1))
	var tr tree
	for i := range 4 {
		tr.add(Leaf{V: 1, Account: a, Seq: uint64(i), Entry: entry(byte(i))})
	}
	v := extend(t, NewView(), &tr, 2)
	bad := Leaf{V: 2, Account: a, Seq: 2, Entry: entry(2)}
	for _, tc := range []struct {
		name   string
		h      Checkpoint
		leaves [][]byte
		want   error
	}{
		{"rollback", tr.head(1), nil, ErrRollback},
		{"same size, other root", Checkpoint{Size: 2, Root: Hash{1}}, nil, ErrSplit},
		{"wrong root", Checkpoint{Size: 4, Root: tr.head(3).Root}, tr.enc[2:4], ErrSplit},
		{"too few leaves", tr.head(4), tr.enc[2:3], ErrMalformed},
		{"too many leaves", tr.head(3), tr.enc[2:4], ErrMalformed},
		{"bad leaf", tr.head(3), [][]byte{bad.Encode()}, ErrMalformed},
		{"too large", Checkpoint{Size: MaxViewLeaves + 1}, nil, ErrTooLarge},
	} {
		if _, err := v.Extend(tc.h, tc.leaves); !errors.Is(err, tc.want) {
			t.Fatalf("%s: %v", tc.name, err)
		}
	}
	// A view of exactly MaxViewLeaves is allowed (the limit is not off by one): it fails on the leaf count.
	if _, err := v.Extend(Checkpoint{Size: MaxViewLeaves}, nil); !errors.Is(err, ErrMalformed) {
		t.Fatal("MaxViewLeaves")
	}
}

func TestViewConflicts(t *testing.T) {
	a, b := Tag(acct(1)), Tag(acct(2))
	var tr tree
	tr.add(Leaf{V: 1, Account: a, Seq: 0, Entry: entry(1)})
	tr.add(Leaf{V: 1, Account: a, Seq: 1, Entry: entry(2)})
	tr.add(Leaf{V: 1, Account: b, Seq: 0, Entry: entry(9)})
	v := extend(t, NewView(), &tr, 3)
	v.SetChecked(a, 2)
	if c, n := v.Checked(a); c != 2 || n != 2 {
		t.Fatalf("checked %d of %d", c, n)
	}
	tr.add(Leaf{V: 1, Account: a, Seq: 1, Entry: entry(3)}) // index 3: a second entry at seq 1 (a fork)
	tr.add(Leaf{V: 1, Account: a, Seq: 5, Entry: entry(4)}) // index 4: a gap
	tr.add(Leaf{V: 1, Account: a, Seq: 2, Entry: entry(5)}) // index 5: continues the newest branch
	before := v
	v = extend(t, v, &tr, 6)
	if got, _, _ := before.Logged(a); got[1] != entry(2) {
		t.Fatal("Extend changed the entries of its receiver")
	}
	if len(v.Conflicts) != 2 || v.Conflicts[0] != (Conflict{Index: 3, Tag: a, Seq: 1}) ||
		v.Conflicts[1] != (Conflict{Index: 4, Tag: a, Seq: 5}) {
		t.Fatalf("conflicts %+v", v.Conflicts)
	}
	got, last, _ := v.Logged(a)
	if len(got) != 3 || got[1] != entry(3) || got[2] != entry(5) || last != 5 {
		t.Fatalf("a follows the branch logged last: %v %d", got, last)
	}
	if c, n := v.Checked(a); c != 1 || n != 3 {
		t.Fatalf("the cut lowers checked: %d of %d", c, n)
	}
	if !v.Conflicted(a, 0) || !v.Conflicted(a, 4) || v.Conflicted(a, 5) || v.Conflicted(a, 9) || v.Conflicted(b, 0) ||
		v.Conflicted(Tag(acct(7)), 0) {
		t.Fatal("conflicted")
	}
	if c, n := v.Checked(Tag(acct(7))); c != 0 || n != 0 {
		t.Fatal("checked of an unknown tag")
	}
	v.SetChecked(Tag(acct(7)), 3) // no effect
	v.SetChecked(b, 9)
	if c, _ := v.Checked(b); c != 1 {
		t.Fatal("SetChecked is bounded by the logged entries")
	}
}

func TestViewConflictCap(t *testing.T) {
	a := Tag(acct(1))
	var tr tree
	for range MaxConflicts + 3 {
		tr.add(Leaf{V: 1, Account: a, Seq: 0, Entry: entry(1)})
	}
	v := extend(t, NewView(), &tr, len(tr.enc))
	if len(v.Conflicts) != MaxConflicts {
		t.Fatalf("%d conflicts kept", len(v.Conflicts))
	}
	if !v.Conflicted(a, uint64(len(tr.enc)-1)) {
		t.Fatal("a conflict beyond the cap still marks the tag")
	}
}

func TestViewCheck(t *testing.T) {
	a, b := Tag(acct(1)), Tag(acct(2))
	var tr tree
	tr.add(Leaf{V: 1, Account: a, Seq: 0, Entry: entry(1)})
	tr.add(Leaf{V: 1, Account: b, Seq: 0, Entry: entry(2)})
	tr.add(Leaf{V: 1, Account: a, Seq: 0, Entry: entry(3)})
	good := extend(t, NewView(), &tr, 3)
	if len(good.Tags) != 2 || len(good.Conflicts) != 1 {
		t.Fatal("fixture")
	}
	for _, tc := range []struct {
		name string
		edit func(v *View)
	}{
		{"too large", func(v *View) { v.Size = MaxViewLeaves + 1 }},
		{"frontier length", func(v *View) { v.Frontier = v.Frontier[:1] }},
		{"root", func(v *View) { v.Root[0] ^= 1 }},
		{"order", func(v *View) { v.Tags[0], v.Tags[1] = v.Tags[1], v.Tags[0] }},
		{"duplicate", func(v *View) { v.Tags[1].Tag = v.Tags[0].Tag }},
		{"partial hash", func(v *View) { v.Tags[0].Entries = v.Tags[0].Entries[:31] }},
		{"last", func(v *View) { v.Tags[0].Last = v.Size }},
		{"last beyond", func(v *View) { v.Tags[0].Last = v.Size + 5 }},
		{"checked", func(v *View) { v.Tags[0].Checked = 2 }},
		{"conflict mark", func(v *View) { v.Tags[0].Conflict = v.Size + 1 }},
		{"total", func(v *View) { v.Tags[0].Entries = append(v.Tags[0].Entries, make([]byte, 64)...) }},
		{"conflict index", func(v *View) { v.Conflicts[0].Index = v.Size }},
		{"conflict index beyond", func(v *View) { v.Conflicts[0].Index = v.Size + 5 }},
		{"conflict order", func(v *View) { v.Conflicts = append(v.Conflicts, v.Conflicts[0]) }},
		{"conflicts descending", func(v *View) {
			v.Conflicts = []Conflict{{Index: 2, Tag: a, Seq: 0}, {Index: 1, Tag: a, Seq: 0}}
		}},
		{"conflicts", func(v *View) { v.Conflicts = make([]Conflict, MaxConflicts+1) }},
	} {
		v := good.clone()
		tc.edit(&v)
		if err := v.Check(); !errors.Is(err, ErrMalformed) {
			t.Fatalf("%s: %v", tc.name, err)
		}
	}
	// Boundaries that are valid: the conflict mark at size, checked equal to the entries, ascending conflicts.
	v := good.clone()
	v.Tags[0].Conflict = v.Size
	v.Tags[0].Checked = 1
	if err := v.Check(); err != nil {
		t.Fatal(err)
	}
	var tr2 tree
	for range 4 {
		tr2.add(Leaf{V: 1, Account: a, Seq: 0, Entry: entry(1)})
	}
	v4 := extend(t, NewView(), &tr2, 4)
	if len(v4.Conflicts) != 3 {
		t.Fatal("three ascending conflicts")
	}
	// More conflicts than the cap, each valid and ascending: refused by the count alone.
	var tr3 tree
	for range MaxConflicts + 2 {
		tr3.add(Leaf{V: 1, Account: a, Seq: 0, Entry: entry(1)})
	}
	v5 := extend(t, NewView(), &tr3, len(tr3.enc))
	cs := make([]Conflict, MaxConflicts+1)
	for i := range cs {
		cs[i] = Conflict{Index: uint64(i + 1), Tag: a}
	}
	v5.Conflicts = cs
	if err := v5.Check(); !errors.Is(err, ErrMalformed) {
		t.Fatal("too many conflicts")
	}
	// A frontier of the wrong length is refused even when the root is the empty root.
	empty := NewView()
	empty.Frontier = []Hash{{1}}
	if err := empty.Check(); !errors.Is(err, ErrMalformed) {
		t.Fatal("frontier of an empty view")
	}
	// A view of exactly MaxViewLeaves leaves is valid.
	big := NewView()
	big.Size, big.Frontier, big.Root = MaxViewLeaves, []Hash{{7}}, Hash{7}
	if err := big.Check(); err != nil {
		t.Fatal(err)
	}
}

func TestMonitorAndCovers(t *testing.T) {
	a := Tag(acct(1))
	var tr tree
	for i := range 3 {
		tr.add(Leaf{V: 1, Account: a, Seq: uint64(i), Entry: entry(byte(i))})
	}
	v := extend(t, NewView(), &tr, 3)
	copy3 := []Hash{entry(0), entry(1), entry(2)}
	for _, tc := range []struct {
		name   string
		before uint64
		copy   []Hash
		n      uint64
		want   error
	}{
		{"equal", 3, copy3, 3, nil},
		{"copy shorter", 2, copy3[:2], 3, nil},
		{"copy longer", 3, append(copy3, entry(9)), 3, nil},
		{"unlogged", 4, append(copy3, entry(9)), 3, ErrUnlogged},
		{"mismatch", 3, []Hash{entry(0), entry(7), entry(2)}, 3, ErrMismatch},
	} {
		n, err := v.Monitor(a, tc.before, tc.copy)
		if n != tc.n || !errors.Is(err, tc.want) {
			t.Fatalf("%s: %d %v", tc.name, n, err)
		}
	}
	if n, err := v.Monitor(Tag(acct(9)), 0, nil); n != 0 || err != nil {
		t.Fatalf("unknown account: %d %v", n, err)
	}
	for _, tc := range []struct {
		name      string
		copy      []Hash
		witnessed uint64
		k         int
		want      error
	}{
		{"no witnesses", copy3, 0, 0, nil},
		{"witnessed", copy3, 3, 1, nil},
		{"witnessed at the boundary", copy3, 2, 1, ErrUnwitnessed},
		{"witnessed below the boundary", copy3, 1, 1, ErrUnwitnessed},
		{"unlogged", append(copy3, entry(9)), 3, 0, ErrUnlogged},
		{"withheld", copy3[:2], 3, 0, ErrRollback},
		{"mismatch", []Hash{entry(0), entry(7), entry(2)}, 3, 0, ErrMismatch},
	} {
		if err := v.Covers(a, tc.copy, tc.witnessed, uint64(tc.k)); !errors.Is(err, tc.want) {
			t.Fatalf("%s: %v", tc.name, err)
		}
	}
}

func TestWitnessed(t *testing.T) {
	for _, tc := range []struct {
		sizes []uint64
		k     int
		want  uint64
	}{
		{nil, 0, 0},
		{[]uint64{5}, 0, 0},
		{nil, 1, 0},
		{[]uint64{5}, 1, 5},
		{[]uint64{5, 9, 7}, 1, 9},
		{[]uint64{5, 9, 7}, 2, 7},
		{[]uint64{5, 9, 7}, 3, 5},
		{[]uint64{5, 9, 7}, 4, 0},
		{[]uint64{4, 4}, 2, 4},
		{[]uint64{1, 2, 3, 4, 5, 6}, 2, 5},
		{[]uint64{6, 5, 4, 3, 2, 1}, 5, 2},
	} {
		in := append([]uint64(nil), tc.sizes...)
		if got := Witnessed(tc.sizes, uint64(tc.k)); got != tc.want {
			t.Fatalf("%v k=%d: %d", tc.sizes, tc.k, got)
		}
		for i := range in {
			if in[i] != tc.sizes[i] {
				t.Fatal("Witnessed sorted its input")
			}
		}
	}
}

func TestViewWaive(t *testing.T) {
	a := Tag(acct(1))
	var tr tree
	for i := range 4 {
		tr.add(Leaf{V: 1, Account: a, Seq: uint64(i), Entry: entry(byte(i))})
	}
	v := extend(t, NewView(), &tr, 4)
	v.Waive(Tag(acct(9)), 0) // unknown tag: nothing
	forked := []Hash{entry(0), entry(1), entry(7), entry(8)}
	if _, err := v.Monitor(a, 4, forked); !errors.Is(err, ErrMismatch) {
		t.Fatal("fork not seen")
	}
	v.Waive(a, 2)
	if _, err := v.Monitor(a, 4, forked); err != nil {
		t.Fatal(err)
	}
	if err := v.Covers(a, forked, 0, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Monitor(a, 4, []Hash{entry(9), entry(1)}); !errors.Is(err, ErrMismatch) {
		t.Fatal("a position before the waiver is compared")
	}
	if err := v.Check(); err != nil {
		t.Fatal(err)
	}
	// Positions logged later are compared.
	tr.add(Leaf{V: 1, Account: a, Seq: 4, Entry: entry(4)})
	v = extend(t, v, &tr, 5)
	if _, err := v.Monitor(a, 5, append(forked, entry(5))); !errors.Is(err, ErrMismatch) {
		t.Fatal("a later position is not compared")
	}
	// A waiver beyond the tag's end is clipped to it; a cut lowers it.
	v.Waive(a, 9)
	if v.Tags[0].WaiveFrom != 5 || v.Tags[0].WaiveTo != 5 {
		t.Fatalf("waive %d..%d", v.Tags[0].WaiveFrom, v.Tags[0].WaiveTo)
	}
	v.Waive(a, 2)
	tr.add(Leaf{V: 1, Account: a, Seq: 1, Entry: entry(6)})
	v = extend(t, v, &tr, 6)
	if got, _, _ := v.Logged(a); len(got) != 5 || got[1] != entry(6) || got[4] != entry(4) {
		t.Fatalf("a conflict replaces one position and keeps the later ones: %v", got)
	}
	for name, edit := range map[string]func(x *TagLog){
		"beyond":   func(x *TagLog) { x.WaiveTo = 6 },
		"reversed": func(x *TagLog) { x.WaiveFrom, x.WaiveTo = 2, 1 },
	} {
		c := v.clone()
		edit(&c.Tags[0])
		if err := c.Check(); !errors.Is(err, ErrMalformed) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	c := v.clone()
	c.Tags[0].WaiveFrom, c.Tags[0].WaiveTo = 5, 5
	if err := c.Check(); err != nil {
		t.Fatal("an empty waiver at the end is valid")
	}
	// A carried-over waiver is clipped to the positions the tag holds and replaces the earlier one.
	for _, tc := range []struct{ from, to, wantFrom, wantTo uint64 }{
		{1, 3, 1, 3}, {3, 2, 2, 2}, {4, 9, 4, 5}, {7, 9, 5, 5}, {0, 0, 0, 0},
	} {
		v.WaiveRange(a, tc.from, tc.to)
		if from, to := v.Waived(a); from != tc.wantFrom || to != tc.wantTo {
			t.Fatalf("WaiveRange(%d, %d): %d..%d", tc.from, tc.to, from, to)
		}
	}
	v.WaiveRange(Tag(acct(9)), 1, 2) // unknown tag: nothing
	if from, to := v.Waived(Tag(acct(9))); from != 0 || to != 0 {
		t.Fatal("waiver of an unknown tag")
	}
}

// TestViewAcknowledge (TL-7a): acknowledging a tag's conflicts raises that tag's baseline to the view's size; other
// tags keep their conflicts, and a conflict logged later is one again.
func TestViewAcknowledge(t *testing.T) {
	a, b := Tag(acct(1)), Tag(acct(2))
	var tr tree
	tr.add(Leaf{V: 1, Account: a, Seq: 0, Entry: entry(1)})
	tr.add(Leaf{V: 1, Account: b, Seq: 0, Entry: entry(2)})
	tr.add(Leaf{V: 1, Account: a, Seq: 0, Entry: entry(3)}) // index 2: a's conflict
	tr.add(Leaf{V: 1, Account: b, Seq: 0, Entry: entry(4)}) // index 3: b's conflict
	v := extend(t, NewView(), &tr, 4)
	v.Acknowledge(Tag(acct(9))) // unknown tag: nothing
	v.Acknowledge(a)
	if v.Conflicted(a, 0) || !v.Conflicted(b, 0) || !v.Conflicted(b, 3) || v.Conflicted(b, 4) {
		t.Fatal("conflicted after acknowledging a")
	}
	ia, _ := v.find(a)
	ib, _ := v.find(b)
	if v.Tags[ia].Baseline != 4 || v.Tags[ib].Baseline != 0 {
		t.Fatalf("baselines %d %d", v.Tags[ia].Baseline, v.Tags[ib].Baseline)
	}
	ca, cb := v.Conflicts[0], v.Conflicts[1] // indexes 2 (a) and 3 (b)
	if !v.Acknowledged(ca, 0) || v.Acknowledged(cb, 0) || v.Acknowledged(cb, 3) || !v.Acknowledged(cb, 4) {
		t.Fatal("acknowledged")
	}
	if v.Acknowledged(Conflict{Index: 1, Tag: Tag(acct(9))}, 1) || !v.Acknowledged(Conflict{Index: 1, Tag: Tag(acct(9))}, 2) {
		t.Fatal("a conflict of an unknown tag")
	}
	if err := v.Check(); err != nil {
		t.Fatal(err)
	}
	tr.add(Leaf{V: 1, Account: a, Seq: 0, Entry: entry(5)}) // index 4: a later conflict of a
	v = extend(t, v, &tr, 5)
	if !v.Conflicted(a, 0) || !v.Conflicted(a, 4) || v.Conflicted(a, 5) {
		t.Fatal("a later conflict of an acknowledged tag")
	}
	c := v.clone()
	c.Tags[ia].Baseline = 6
	if err := c.Check(); !errors.Is(err, ErrMalformed) {
		t.Fatalf("a baseline beyond the view: %v", err)
	}
	c.Tags[ia].Baseline = 5
	if err := c.Check(); err != nil {
		t.Fatal("a baseline at the view's size is valid")
	}
}

// TestViewTags (TL-3): a tree with more than MaxViewTags accounts does not extend a view, unless its leaves do not even
// produce the head (a split stays a split); a stored view beyond the bound is refused.
func TestViewTags(t *testing.T) {
	leaves := make([][]byte, MaxViewTags+1)
	hashes := make([]Hash, len(leaves))
	for i := range leaves {
		tag := Hash{byte(i >> 16), byte(i >> 8), byte(i)}
		l := Leaf{V: Version, Account: tag, Seq: 0, Entry: tag}
		leaves[i], hashes[i] = l.Encode(), l.Hash()
	}
	v := NewView()
	full, err := v.Extend(Checkpoint{Size: MaxViewTags, Root: Root(hashes[:MaxViewTags])}, leaves[:MaxViewTags])
	if err != nil || len(full.Tags) != MaxViewTags || full.Check() != nil {
		t.Fatalf("%d tags: %v", len(full.Tags), err)
	}
	if _, err := full.Extend(Checkpoint{Size: MaxViewTags + 1, Root: Root(hashes)}, leaves[MaxViewTags:]); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("one more: %v", err)
	}
	if _, err := full.Extend(Checkpoint{Size: MaxViewTags + 1, Root: Hash{1}}, leaves[MaxViewTags:]); !errors.Is(err, ErrSplit) {
		t.Fatalf("split: %v", err)
	}
	last := full.Tags[MaxViewTags-1]
	last.Tag[31]++
	last.Entries = nil // more entries than leaves would be refused on their own
	full.Tags = append(full.Tags, last)
	if !errors.Is(full.Check(), ErrMalformed) {
		t.Fatal("stored view beyond the bound accepted")
	}
}
