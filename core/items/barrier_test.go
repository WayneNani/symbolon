package items

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// madeChain is a chain of empty heads by A from the first head on, at the given vault-log positions.
type madeChain struct {
	*fixture
	pos   []LogRef
	steps []Step
	refs  []HeadRef
}

func (f *fixture) chainAt(t testing.TB, seqs ...uint64) *madeChain {
	t.Helper()
	m := &madeChain{fixture: f}
	var prev *Hash
	for i, seq := range seqs {
		p := []LogRef{{}, f.log1, f.log2, f.log3}[seq]
		h := Head{V: 1, Vault: f.vault, Seq: uint64(i), Prev: prev, VaultLog: p, Author: f.authorA, Items: ItemsHash(nil)}
		hh := h.Hash()
		prev = &hh
		m.pos = append(m.pos, p)
		m.steps = append(m.steps, Step{Head: signHead(t, f.idA, h)})
		m.refs = append(m.refs, HeadRef{Seq: h.Seq, Hash: hh})
	}
	return m
}

// accepted returns a state that accepted the first n heads before any barrier was known.
func (m *madeChain) accepted(t testing.TB, n int) *VaultState {
	t.Helper()
	s := NewVaultState(m.vault)
	m.auth.barriers = nil
	if _, err := s.AcceptChain(m.reader, m.steps[:n], BlobMap{}); err != nil {
		t.Fatalf("prefix %d: %v", n, err)
	}
	return s
}

func barrier(q uint64, h HeadRef) Barrier { return Barrier{Seq: q, Head: &h} }

// TestRule_HD11 has a case for every line of the tables in HD-11, each for a chain of three heads at the positions 1, 1
// and 2 of which the client accepted some before it learned of the barrier.
func TestRule_HD11(t *testing.T) {
	f := newFixture(t)
	m := f.chainAt(t, 1, 1, 2)
	other := Hash{0xbb}
	fork := func(b Barrier, h int, own bool) *BarrierError {
		return &BarrierError{Barrier: b, Head: m.refs[h], Own: own, Err: ErrFork}
	}
	short := func(b Barrier, h int, own bool) *BarrierError {
		return &BarrierError{Barrier: b, Head: m.refs[h], Own: own, Err: ErrMissing}
	}
	at0, at1, at2 := barrier(2, m.refs[0]), barrier(2, m.refs[1]), barrier(3, m.refs[2])
	wrong1 := barrier(2, HeadRef{Seq: 1, Hash: other})
	beyond := barrier(3, HeadRef{Seq: 3, Hash: other})
	empty := Barrier{Seq: 2}
	first := barrier(2, HeadRef{Hash: other})
	for _, tc := range []struct {
		name     string
		accepted int
		chain    int // the heads that the server serves
		barriers []Barrier
		want     *BarrierError
	}{
		{"the chain goes on after the named head", 0, 3, []Barrier{at1}, nil},
		{"the chain ends at the named head", 0, 3, []Barrier{at2}, nil},
		{"several barriers", 0, 3, []Barrier{at1, at2}, nil},
		{"several barriers with the same head", 0, 3, []Barrier{at1, barrier(2, m.refs[1])}, nil},
		{"a: a head for an old position after the named one", 0, 3, []Barrier{at0}, fork(at0, 1, false)},
		{"a: the first head for an old position, empty chain named", 0, 3, []Barrier{empty}, fork(empty, 0, false)},
		{"b: another head in the place of the named one", 0, 3, []Barrier{wrong1}, fork(wrong1, 1, false)},
		{"c: the chain ends before the named head", 0, 3, []Barrier{beyond}, short(beyond, 2, false)},
		{"c: the last of several barriers", 0, 2, []Barrier{at1, at2}, short(at2, 1, false)},
		{"c: no head at all", 0, 0, []Barrier{first}, &BarrierError{Barrier: first, Empty: true, Own: true, Err: ErrMissing}},
		{"no head, empty chain named", 0, 0, []Barrier{empty}, nil},
		{"accepted before the named head, the chain goes on to it", 1, 3, []Barrier{at1}, nil},
		{"accepted before the named head, the chain goes on to another", 1, 3, []Barrier{wrong1}, fork(wrong1, 1, false)},
		{"accepted before the named head, nothing follows", 1, 1, []Barrier{at1}, short(at1, 0, true)},
		{"the accepted head is the named one", 2, 2, []Barrier{at1}, nil},
		{"the accepted head stands in the place of the named one", 2, 2, []Barrier{wrong1}, fork(wrong1, 1, true)},
		{"accepted after the named head for an old position", 2, 2, []Barrier{at0}, fork(at0, 1, true)},
		{"the same, and the chain goes on after the barrier", 2, 3, []Barrier{at0}, fork(at0, 1, true)},
		{"accepted for an old position, empty chain named", 1, 3, []Barrier{empty}, fork(empty, 0, true)},
		{"accepted after the named head behind the barrier", 3, 3, []Barrier{at1}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := m.accepted(t, tc.accepted)
			before := s.clone()
			f.auth.barriers = tc.barriers
			_, err := s.AcceptChain(f.reader, m.steps[tc.accepted:tc.chain], BlobMap{})
			if tc.want == nil {
				if err != nil {
					t.Fatal(err)
				}
				if h, _ := s.Head(); tc.chain > 0 && h != m.refs[tc.chain-1] {
					t.Fatalf("head %+v", h)
				}
				return
			}
			var got *BarrierError
			if !errors.As(err, &got) || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %+v (%v), want %+v", got, err, tc.want)
			}
			if !errors.Is(err, tc.want.Err) || !strings.Contains(err.Error(), fmt.Sprintf("seq %d ", tc.want.Barrier.Seq)) {
				t.Fatalf("error %v", err)
			}
			if !reflect.DeepEqual(s, before) {
				t.Fatal("a rejected chain changed the state")
			}
		})
	}
}

// chainModel judges a whole chain by HD-11 as the rule is written, with every head at hand.
func chainModel(m *madeChain, barriers []Barrier) error {
	var err error
	for _, b := range barriers {
		s, k := -1, Hash{}
		if b.Head != nil {
			s, k = int(b.Head.Seq), b.Head.Hash
		}
		for i, p := range m.pos {
			if p.Seq < b.Seq && i > s || i == s && m.refs[i].Hash != k {
				return ErrFork
			}
		}
		if len(m.pos)-1 < s {
			err = ErrMissing
		}
	}
	return err
}

// serverModel judges a stored chain by SY-10 as the server's rule is written: every entry that names a head counts for
// every head. cycle reports a head that names the barrier's position or a later one although it stands at or before the
// head that the barrier names: the two would contain each other's hash, so nobody can make them. The server refuses them,
// since it does not recompute hashes; HD-11 needs no rule for them.
func serverModel(m *madeChain, barriers []Barrier) (fine, cycle bool) {
	fine = true
	for _, b := range barriers {
		s, k := -1, Hash{}
		if b.Head != nil {
			s, k = int(b.Head.Seq), b.Head.Hash
		}
		if s >= len(m.refs) { // the entry was stored only if its head was the end of the chain
			fine = false
		}
		for i, p := range m.pos {
			switch {
			case i == s && m.refs[i].Hash != k, p.Seq < b.Seq && i > s:
				fine = false
			case p.Seq >= b.Seq && i <= s:
				fine, cycle = false, true
			}
		}
	}
	return fine, cycle
}

// barriersFor returns barriers at two positions that name every head of the chain, another one in its place, the one
// after its end and the empty chain.
func (m *madeChain) barriersFor() []Barrier {
	var out []Barrier
	for q := uint64(2); q <= 3; q++ {
		out = append(out, Barrier{Seq: q}, barrier(q, HeadRef{Seq: uint64(len(m.refs)), Hash: Hash{0xcc}}))
		for _, r := range m.refs {
			out = append(out, barrier(q, r), barrier(q, HeadRef{Seq: r.Seq, Hash: Hash{0xbb}}))
		}
	}
	return out
}

// TestModel_Barriers compares the check, which knows only the last accepted head, with chainModel: for every chain of up
// to three heads, every barrier and pair of barriers, and every number of heads accepted earlier. When a client accepted
// a head it knew the log at least up to the head's position; the barriers up to there are checked then.
func TestModel_Barriers(t *testing.T) {
	f := newFixture(t)
	falling := 0
	check := func(m *madeChain, barriers []Barrier) {
		want := chainModel(m, barriers)
		// Client and server decide alike, also for barriers whose heads fall along the log (a server that lost heads).
		if fine, cycle := serverModel(m, barriers); fine != (want == nil) && !cycle || fine && want != nil {
			t.Fatalf("%+v, %+v: stored by the server %v, the client says %v", m.pos, barriers, fine, want)
		}
		for n := range len(m.steps) + 1 {
			s := NewVaultState(m.vault)
			f.auth.barriers = nil
			if n > 0 {
				i := slices.IndexFunc(barriers, func(b Barrier) bool { return b.Seq > m.pos[n-1].Seq })
				if i < 0 {
					i = len(barriers)
				}
				f.auth.barriers = barriers[:i]
			}
			if _, err := s.AcceptChain(f.reader, m.steps[:n], BlobMap{}); err != nil {
				if errors.Is(err, ErrFork) && !errors.Is(want, ErrFork) {
					t.Fatalf("%+v, %+v: %d heads are a fork, the chain is %v", m.pos, barriers, n, want)
				}
				continue // the client never accepted these heads alone
			}
			f.auth.barriers = barriers
			parts := s.clone()
			_, err := s.AcceptChain(f.reader, m.steps[n:], BlobMap{})
			if !errors.Is(err, want) || (err == nil) != (want == nil) {
				t.Fatalf("%+v, %+v after %d heads: %v, model %v", m.pos, barriers, n, err, want)
			}
			if n == len(m.steps) {
				continue
			}
			_, perr := parts.AcceptPart(f.reader, m.steps[n:n+1], BlobMap{})
			if perr == nil {
				_, perr = parts.AcceptChain(f.reader, m.steps[n+1:], BlobMap{})
			}
			if !errors.Is(perr, want) || (perr == nil) != (want == nil) {
				t.Fatalf("%+v, %+v after %d heads in two parts: %v, model %v", m.pos, barriers, n, perr, want)
			}
		}
	}
	for _, seqs := range [][]uint64{{}, {1}, {2}, {3}, {1, 1}, {1, 2}, {1, 3}, {2, 2}, {2, 3}, {1, 1, 1}, {1, 1, 2},
		{1, 2, 2}, {1, 2, 3}, {2, 2, 3}} {
		m := f.chainAt(t, seqs...)
		all := m.barriersFor()
		for i, a := range all {
			check(m, []Barrier{a})
			if len(seqs) != 2 {
				continue
			}
			for _, b := range all[i:] {
				check(m, []Barrier{a, b})
			}
			for _, b := range all { // the named head falls, or null follows a head
				if a.Seq < b.Seq && a.Head != nil && (b.Head == nil || b.Head.Seq < a.Head.Seq) {
					falling++
				}
			}
		}
	}
	if falling == 0 {
		t.Fatal("no pair of barriers names a lower head later")
	}
}

// TestBarrierSnapshot: AcceptSnapshot checks the barriers for the head it takes, which ends the chain (HD-11).
func TestBarrierSnapshot(t *testing.T) {
	f := newFixture(t)
	m := f.chainAt(t, 1, 2)
	for _, tc := range []struct {
		b    Barrier
		want error
	}{
		{barrier(2, m.refs[0]), nil},
		{barrier(3, m.refs[1]), nil},
		{barrier(3, m.refs[0]), ErrFork},
		{barrier(3, HeadRef{Seq: 1}), ErrFork},
		{barrier(3, HeadRef{Seq: 2}), ErrMissing},
	} {
		f.auth.barriers = []Barrier{tc.b}
		s := NewVaultState(f.vault)
		_, err := s.AcceptSnapshot(f.reader, m.steps[1], BlobMap{})
		if !errors.Is(err, tc.want) || (err == nil) != (tc.want == nil) {
			t.Fatalf("%+v: %v, want %v", tc.b, err, tc.want)
		}
		if _, ok := s.Head(); ok != (tc.want == nil) {
			t.Fatal("accepted head")
		}
		var be *BarrierError
		if errors.As(err, &be) && (be.Own || be.Empty || be.Head != m.refs[1]) {
			t.Fatalf("%+v", be)
		}
	}
}

// TestCheckBarriers: a writer checks the accepted head alone.
func TestCheckBarriers(t *testing.T) {
	f := newFixture(t)
	m := f.chainAt(t, 1, 1)
	for _, tc := range []struct {
		n    int
		b    Barrier
		want error
	}{
		{0, Barrier{Seq: 2}, nil},
		{0, barrier(2, m.refs[0]), ErrMissing},
		{0, barrier(2, m.refs[1]), ErrMissing},
		{1, barrier(2, m.refs[0]), nil},
		{1, barrier(2, m.refs[1]), ErrMissing},
		{2, barrier(2, m.refs[0]), ErrFork},
	} {
		s := m.accepted(t, tc.n)
		f.auth.barriers = []Barrier{tc.b}
		err := s.CheckBarriers(f.auth)
		if !errors.Is(err, tc.want) || (err == nil) != (tc.want == nil) {
			t.Fatalf("%d heads, %+v: %v, want %v", tc.n, tc.b, err, tc.want)
		}
		var be *BarrierError
		if errors.As(err, &be) && (!be.Own || be.Empty != (tc.n == 0)) {
			t.Fatalf("%+v", be)
		}
	}
}

// TestBarriersUnknown: without a validated log nothing is accepted, also no chain without heads.
func TestBarriersUnknown(t *testing.T) {
	f := newFixture(t)
	m := f.chainAt(t, 1)
	f.auth.noLog = true
	s := NewVaultState(f.vault)
	_, chain := s.AcceptChain(f.reader, nil, BlobMap{})
	_, part := s.AcceptPart(f.reader, m.steps, BlobMap{})
	_, snap := s.AcceptSnapshot(f.reader, m.steps[0], BlobMap{})
	_, waits := s.Waiting(f.reader, nil, BlobMap{})
	for i, err := range []error{chain, part, snap, waits, s.CheckBarriers(f.auth)} {
		if !errors.Is(err, errFakeLog) {
			t.Errorf("%d: %v", i, err)
		}
	}
	if _, ok := s.Head(); ok {
		t.Fatal("a head was accepted")
	}
}

// TestBarrierErrorOrder: what a contradiction is reported before, and what before it.
func TestBarrierErrorOrder(t *testing.T) {
	c := newChain(t)
	cur, _ := c.state.Head()
	// A forged head is no contradiction: its signature is checked first.
	c.auth.barriers = []Barrier{barrier(2, cur)}
	if _, err := c.state.AcceptChain(c.reader, []Step{{Head: signHead(t, c.idB, c.successor())}}, c.blobs); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("forged head: %v", err)
	}
	// A server cannot hide a contradiction behind a withheld blob.
	r1 := c.seal(t, c.item, 1, login("v1"))
	s1 := c.next(t, c.idA, c.log1, c.authorA, r1)
	delete(c.blobs, r1.Hash)
	if _, err := c.state.AcceptChain(c.reader, []Step{s1}, c.blobs); !errors.Is(err, ErrFork) {
		t.Fatalf("withheld blob: %v", err)
	}
	// A chain that is too short is reported before the anchor that may be missing with the rest of it.
	g := c.auth.grants[c.acctA]
	g.rotatedAt = 100
	c.auth.grants[c.acctA] = g
	c.auth.barriers = nil
	empty := c.rawHead(t, c.successor())
	if _, err := c.state.AcceptChain(c.reader, []Step{empty}, c.blobs); !errors.Is(err, ErrAnchorPending) {
		t.Fatalf("no barrier: %v", err)
	}
	c.auth.barriers = []Barrier{barrier(2, HeadRef{Seq: 2})}
	if _, err := c.state.AcceptChain(c.reader, []Step{empty}, c.blobs); !errors.Is(err, ErrMissing) {
		t.Fatalf("too short: %v", err)
	}
	if ws, err := c.state.Waiting(c.reader, []Step{empty}, c.blobs); !errors.Is(err, ErrMissing) || ws != nil {
		t.Fatalf("waiting heads of a chain that is too short: %v %v", ws, err)
	}
	// A part may end early; it may not contradict.
	c.auth.grants[c.acctA] = grant{identity: g.identity, from: g.from, until: g.until}
	if _, err := c.state.clone().AcceptPart(c.reader, []Step{empty}, c.blobs); err != nil {
		t.Fatalf("part: %v", err)
	}
	c.auth.barriers = []Barrier{{Seq: 2}}
	if _, err := c.state.AcceptPart(c.reader, []Step{empty}, c.blobs); !errors.Is(err, ErrFork) {
		t.Fatalf("part: %v", err)
	}
	if revs, err := c.state.AcceptPart(nil, nil, nil); err != nil || revs != nil {
		t.Fatalf("no part: %v", err)
	}
}

// TestBarrierPurged: a barrier between a purged revision and its tombstone does not get in the way of HD-5a.
func TestBarrierPurged(t *testing.T) {
	c, steps, _, _ := purgeChain(t)
	tomb := c.sealAs(t, c.item, 2, &Plain{Type: TypeTombstone}, c.idA, c.authorA, c.log2, 0)
	c.blobs[tomb.Hash] = tomb.Bytes
	s1, err := DecodeSignedHead(steps[0].Head)
	if err != nil {
		t.Fatal(err)
	}
	h := Head{V: 1, Vault: c.vault, Seq: 2, Prev: &s1.HeadHash, VaultLog: c.log2, Author: c.authorA,
		Items: ItemsHash([]Triple{tomb.Triple()})}
	steps[1] = Step{Head: signHead(t, c.idA, h), Changes: []Triple{tomb.Triple()}}
	c.auth.barriers = []Barrier{barrier(2, s1.ref())}
	if _, err := c.state.AcceptChain(c.reader, steps, c.blobs); err != nil {
		t.Fatal(err)
	}
}

// TestRule_HD12_CheckEnd: the end of a chain is what an own entry names. Every head of it is verified as for reading, but
// neither its content nor the anchor of its author is asked for, and nothing is accepted.
func TestRule_HD12_CheckEnd(t *testing.T) {
	f := newFixture(t)
	m := f.chainAt(t, 1, 1, 2)
	byB := func(seq uint64, prev *Hash, p LogRef) Head {
		return Head{V: 1, Vault: f.vault, Seq: seq, Prev: prev, VaultLog: p, Author: f.authorB, Items: Hash{0xee}}
	}
	last := byB(3, &m.refs[2].Hash, f.log2) // names items that nobody has
	b := signHead(t, f.idB, last)
	f.auth.grants[f.acctB] = grant{identity: f.idB.Bundle(), from: 0, until: 3, rotatedAt: 9} // B's anchor is missing
	heads := func(tail ...[]byte) [][]byte {
		out := [][]byte{m.steps[0].Head, m.steps[1].Head, m.steps[2].Head}
		return append(out, tail...)
	}
	endOf := func(i int) End { return End{HeadRef: m.refs[i], Author: f.acctA} }
	endB := End{HeadRef: HeadRef{Seq: 3, Hash: last.Hash()}, Author: f.acctB}
	older := byB(3, &m.refs[2].Hash, f.log1)
	late := byB(3, &m.refs[2].Hash, f.log3)
	other := Barrier{Seq: 2, Head: &HeadRef{Seq: 1, Hash: Hash{0xbb}}}
	for name, tc := range map[string]struct {
		n        int // accepted before
		heads    [][]byte
		barriers []Barrier
		want     End
		err      error
		own      bool
	}{
		"empty":                      {},
		"empty, a barrier says so":   {barriers: []Barrier{{Seq: 2}}},
		"empty, a barrier names one": {barriers: []Barrier{barrier(2, m.refs[0])}, err: ErrMissing, own: true},
		"nothing new":                {n: 2, want: endOf(1)},
		"nothing new, but named":     {n: 2, barriers: []Barrier{barrier(2, m.refs[2])}, err: ErrMissing, own: true},
		"from the first head on":     {heads: heads(b), want: endB},
		"from the accepted one on":   {n: 2, heads: heads(b)[2:], want: endB},
		"under a barrier":            {n: 1, heads: heads(b)[1:], barriers: []Barrier{barrier(2, m.refs[1])}, want: endB},
		"short of a barrier":         {heads: heads()[:1], barriers: []Barrier{barrier(2, m.refs[1])}, err: ErrMissing},
		"another head than named":    {heads: heads(), barriers: []Barrier{other}, err: ErrFork},
		"accepted one contradicts":   {n: 2, heads: heads()[2:], barriers: []Barrier{other}, err: ErrFork, own: true},
		"no head":                    {heads: heads([]byte{1}), err: ErrUnknownFormat},
		"repeated":                   {n: 3, heads: heads()[2:], err: ErrRollback},
		"gap":                        {n: 1, heads: heads()[2:], err: ErrMissing},
		"older position":             {heads: heads(signHead(t, f.idB, older)), err: ErrRollback},
		"forged":                     {heads: heads(signHead(t, f.idA, last)), err: ErrIntegrity},
		"no right to write":          {heads: heads(signHead(t, f.idB, late)), err: errFakeNoWrite},
	} {
		t.Run(name, func(t *testing.T) {
			s := m.accepted(t, tc.n)
			f.auth.barriers = tc.barriers
			before := s.clone()
			end, some, err := s.CheckEnd(f.auth, tc.heads)
			if tc.err != nil {
				if err == nil || some || end != (End{}) {
					t.Fatalf("end %+v (%v): %v", end, some, err)
				}
				var be *BarrierError
				if !errors.Is(err, tc.err) {
					t.Fatalf("got %v, want %v", err, tc.err)
				}
				if errors.As(err, &be) && be.Own != tc.own {
					t.Fatalf("own %v", be.Own)
				}
			} else if err != nil || end != tc.want || some != (tc.want != End{}) {
				t.Fatalf("end %+v (%v): %v", end, some, err)
			}
			if !reflect.DeepEqual(s, before) {
				t.Fatal("the state changed")
			}
		})
	}
	f.auth.noLog = true
	if _, _, err := NewVaultState(f.vault).CheckEnd(f.auth, nil); !errors.Is(err, errFakeLog) {
		t.Fatalf("without a log: %v", err)
	}
}

// TestWaitingHeads: every head that waits for the anchor of its author is listed, not only the one that opened the
// obligation, until the author anchors; signatures are checked, the content and the named heads are not.
func TestWaitingHeads(t *testing.T) {
	f := newFixture(t)
	m := f.chainAt(t, 1)
	f.auth.grants[f.acctB] = grant{identity: f.idB.Bundle(), from: 0, until: 3, rotatedAt: 9}
	heads := [][]byte{m.steps[0].Head}
	prev := m.refs[0].Hash
	add := func(id func(Head) []byte, a Author) {
		p := prev
		h := Head{V: 1, Vault: f.vault, Seq: uint64(len(heads)), Prev: &p, VaultLog: f.log2, Author: a, Items: Hash{0xee}}
		prev = h.Hash()
		heads = append(heads, id(h))
	}
	byA := func(h Head) []byte { return signHead(t, f.idA, h) }
	byB := func(h Head) []byte { return signHead(t, f.idB, h) }
	add(byB, f.authorB)
	add(byA, f.authorA)
	add(byB, f.authorB)
	both := []Waiting{{Account: f.acctB, Seq: 1}, {Account: f.acctB, Seq: 3}}
	// The log names a head that this chain does not reach: the list is shown anyway.
	f.auth.barriers = []Barrier{barrier(3, HeadRef{Seq: 9})}
	s := NewVaultState(f.vault)
	before := s.clone()
	got, err := s.WaitingHeads(f.auth, heads)
	if err != nil || !slices.Equal(got, both) {
		t.Fatalf("got %v %v", got, err)
	}
	if !reflect.DeepEqual(s, before) {
		t.Fatal("the state changed")
	}
	add(byB, Author{Account: f.acctB, Ref: ref(9, 0xb9)})
	if got, err := s.WaitingHeads(f.auth, heads); err != nil || len(got) != 0 {
		t.Fatalf("anchored: %v %v", got, err)
	}
	if got, err := s.WaitingHeads(f.auth, append(heads[:2:2], heads[3])); !errors.Is(err, ErrMissing) || got != nil {
		t.Fatalf("gap: %v %v", got, err)
	}
	f.auth.noLog = true
	if got, err := s.WaitingHeads(f.auth, nil); !errors.Is(err, errFakeLog) || got != nil {
		t.Fatalf("without a log: %v %v", got, err)
	}
}

// TestTriplesAt: the changes of a served chain count only up to the named head and only if its item hash proves them.
func TestTriplesAt(t *testing.T) {
	f := newFixture(t)
	x, y := Triple{Item: ID{1}, Rev: 0, Blob: Hash{1}}, Triple{Item: ID{2}, Rev: 0, Blob: Hash{2}}
	x2 := Triple{Item: ID{1}, Rev: 1, Blob: Hash{3}}
	var steps []Step
	var refs []HeadRef
	var prev *Hash
	for i, state := range [][]Triple{{x}, {x, y}, {x2, y}} {
		h := Head{V: 1, Vault: f.vault, Seq: uint64(i), Prev: prev, VaultLog: f.log1, Author: f.authorA, Items: ItemsHash(state)}
		hh := h.Hash()
		prev = &hh
		steps = append(steps, Step{Head: signHead(t, f.idA, h), Changes: [][]Triple{{x}, {y}, {x2}}[i]})
		refs = append(refs, HeadRef{Seq: h.Seq, Hash: hh})
	}
	for i, want := range [][]Triple{{x}, {x, y}, {x2, y}} {
		if got, ok := TriplesAt(steps, refs[i]); !ok || !slices.Equal(got, want) {
			t.Fatalf("head %d: %v %v", i, got, ok)
		}
	}
	lied := slices.Clone(steps)
	lied[1].Changes = nil
	for name, tc := range map[string]struct {
		steps []Step
		ref   HeadRef
	}{
		"left out":  {lied, refs[1]},
		"not there": {steps, HeadRef{Seq: 1, Hash: Hash{9}}},
		"no head":   {[]Step{{Head: []byte{1}}}, refs[0]},
		"empty":     {nil, refs[0]},
	} {
		if _, ok := TriplesAt(tc.steps, tc.ref); ok {
			t.Errorf("%s: proved", name)
		}
	}
}
