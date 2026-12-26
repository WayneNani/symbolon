package items

import (
	"slices"
	"testing"
)

// TestSortedTriples: the triples stay in order over many small changes, new and repeated items, as a full sort has them.
func TestSortedTriples(t *testing.T) {
	s := NewVaultState(ID{})
	for round := range 40 {
		for i := range round % 5 {
			n := byte(round*37 + i*91)
			s.set(Triple{Item: ID{n % 50}, Rev: uint64(round)})
			s.set(Triple{Item: ID{n % 50}, Rev: uint64(round), Blob: Hash{n}}) // the same item twice
		}
		before := s.clone()
		s.sort()
		want := make([]Triple, 0, len(s.triples))
		for _, tr := range s.triples {
			want = append(want, tr)
		}
		slices.SortFunc(want, func(a, b Triple) int { return compareIDs(a.Item, b.Item) })
		if !slices.Equal(s.Triples(), want) {
			t.Fatalf("round %d: %v, want %v", round, s.Triples(), want)
		}
		if hashSorted(s.sorted) != ItemsHash(want) {
			t.Fatalf("round %d: hash", round)
		}
		if before.sort(); !slices.Equal(before.sorted, want) {
			t.Fatalf("round %d: a copy lost its changes", round)
		}
	}
}

// countingAuth records the authors it is asked for. It has no lock: the race detector finds a call from two goroutines.
type countingAuth struct {
	WriteAuthority
	asked []LogRef
}

func (a *countingAuth) Writer(v ID, p LogRef, author Author) (Identity, error) {
	a.asked = append(a.asked, author.Ref)
	return a.WriteAuthority.Writer(v, p, author)
}

// TestChecksAskOneAtATime: the authority may fetch logs, so a chain asks it for one object after the other, though the
// signatures are checked in parallel.
func TestChecksAskOneAtATime(t *testing.T) {
	c := newChain(t)
	auth := &countingAuth{WriteAuthority: c.auth}
	var steps []Step
	for range 20 {
		st := c.next(t, c.idA, c.log1, c.authorA, c.seal(t, randomID(), 0, login("x")))
		steps = append(steps, st)
		if _, err := c.state.AcceptChain(c.reader, []Step{st}, c.blobs); err != nil {
			t.Fatal(err)
		}
	}
	checks := checkChain(&Reader{Authority: auth, Keys: c.reader.Keys}, c.vault, steps, c.blobs)
	if len(auth.asked) != len(checks.heads)+len(checks.blobs) || len(auth.asked) != 40 {
		t.Fatalf("%d questions for %d heads and %d blobs", len(auth.asked), len(checks.heads), len(checks.blobs))
	}
	for i, h := range checks.heads {
		if h.err != nil || h.head.Head.Seq != checks.heads[0].head.Head.Seq+uint64(i) {
			t.Fatalf("head %d: %v", i, h.err)
		}
	}
}
