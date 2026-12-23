package items

import (
	"errors"
	"testing"
)

func TestSnapshotRoundTrip(t *testing.T) {
	c := newChain(t)
	if _, ok := NewVaultState(c.vault).Snapshot(); ok {
		t.Fatal("empty state must have no snapshot")
	}
	r1 := c.sealAs(t, c.item, 1, login("v1"), c.idB, c.authorB, c.log2, 0)
	c.accept(t, c.next(t, c.idB, c.log2, c.authorB, r1))
	snap, ok := c.state.Snapshot()
	if !ok {
		t.Fatal("no snapshot")
	}
	if len(snap.IKKids) != 2 || len(snap.Authors) != 2 || len(snap.Triples) != 1 {
		t.Fatalf("snapshot %d kids, %d authors, %d triples", len(snap.IKKids), len(snap.Authors), len(snap.Triples))
	}
	r, err := RestoreVaultState(snap)
	if err != nil {
		t.Fatal(err)
	}
	h1, _ := c.state.Head()
	h2, _ := r.Head()
	if h1 != h2 || r.Vault() != c.vault {
		t.Fatal("restored head differs")
	}
	// The restored state continues the chain exactly like the original (IT-5 and HD-6 survive).
	reuse := c.sealAs(t, c.item, 2, login("v2"), c.idA, c.authorA, c.log2, 0)
	st := c.next(t, c.idA, c.log2, c.authorA, reuse)
	if _, err := r.AcceptChain(c.reader, []Step{st}, c.blobs); err != nil {
		t.Fatalf("restored state rejects the next head: %v", err)
	}
	// HD-6 is restored: B's position cannot go backwards.
	old := c.authorB
	old.Ref.Seq = 1
	h := r.head
	prev := r.headHash
	back := Head{V: 1, Vault: c.vault, Seq: h.Seq + 1, Prev: &prev, VaultLog: c.log2, Author: old, Items: h.Items}
	if _, err := r.AcceptChain(c.reader, []Step{{Head: signHead(t, c.idB, back)}}, c.blobs); !errors.Is(err, ErrRollback) {
		t.Fatalf("author position going back after restore: %v", err)
	}
}

// TestSnapshotAuthorAtGenesis: an author whose account log ends at its genesis (seq 0) is recorded like any other.
func TestSnapshotAuthorAtGenesis(t *testing.T) {
	s, a := NewVaultState(ID{1}), Author{Account: ID{2}, Ref: ref(0, 0xa0)}
	s.noteAuthor(a)
	if seq, ok := s.authorSeq[a.Account]; !ok || seq != 0 {
		t.Fatalf("author at seq 0: %d, recorded %v", seq, ok)
	}
}

func TestRestoreVaultStateRejects(t *testing.T) {
	c := newChain(t)
	good, _ := c.state.Snapshot()
	clone := func() Snapshot {
		s := good
		s.Triples = append([]Triple(nil), good.Triples...)
		s.IKKids = append([]ID(nil), good.IKKids...)
		s.Authors = append([]AuthorSeq(nil), good.Authors...)
		return s
	}
	prev := Hash{1}
	tooMany := make([]Triple, MaxItems+1)
	for name, fn := range map[string]func(*Snapshot){
		"version":         func(s *Snapshot) { s.Head.V = 2 },
		"seq0-with-prev":  func(s *Snapshot) { s.Head.Prev = &prev },
		"seq1-no-prev":    func(s *Snapshot) { s.Head.Seq = 1 },
		"too-many":        func(s *Snapshot) { s.Triples = tooMany },
		"duplicate-item":  func(s *Snapshot) { s.Triples = append(s.Triples, s.Triples[0]) },
		"items-hash":      func(s *Snapshot) { s.Triples[0].Rev = 9 },
		"duplicate-kid":   func(s *Snapshot) { s.IKKids = append(s.IKKids, s.IKKids[0]) },
		"duplicate-autor": func(s *Snapshot) { s.Authors = append(s.Authors, s.Authors[0]) },
		"author-below":    func(s *Snapshot) { s.Authors[0].Seq = 0 },
	} {
		s := clone()
		fn(&s)
		if _, err := RestoreVaultState(s); !errors.Is(err, ErrIntegrity) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	// A later head (seq 1 with prev) restores.
	r1 := c.seal(t, c.item, 1, login("v1"))
	c.accept(t, c.next(t, c.idA, c.log1, c.authorA, r1))
	later, _ := c.state.Snapshot()
	if _, err := RestoreVaultState(later); err != nil {
		t.Fatal(err)
	}
}
