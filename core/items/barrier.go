package items

import (
	"fmt"
	"slices"
)

// Barrier is a vault-log entry that names a head (04 HD-11, 03 VL-11): the position of the entry in the vault log and
// the head that was the last one when it was signed, or nil for the empty chain.
type Barrier struct {
	Seq  uint64
	Head *HeadRef
}

// BarrierError is a head chain that contradicts a barrier (HD-11), with what a client shows about it. It matches
// ErrFork when Head contradicts the barrier, and ErrMissing when the chain ends before the head that the barrier names.
type BarrierError struct {
	Barrier Barrier
	Head    HeadRef // the head that contradicts, or the end of the chain that is too short
	Empty   bool    // the chain that is too short has no head at all
	Own     bool    // Head was accepted before
	Err     error   // ErrFork or ErrMissing
}

// Error implements the error interface.
func (e *BarrierError) Error() string {
	return fmt.Sprintf("%v: the head chain does not hold what the vault-log entry at seq %d names (HD-11)", e.Err, e.Barrier.Seq)
}

// Unwrap returns ErrFork or ErrMissing.
func (e *BarrierError) Unwrap() error { return e.Err }

// Admits reports whether a head with this position in the vault log may stand in a chain under the barrier: a head for a
// position before the barrier has at most the named seq (HD-11 a), and the head with that seq is the named one (b). The
// empty chain counts as the head before the first one.
func (b Barrier) Admits(h HeadRef, logSeq uint64) bool {
	if b.Head != nil {
		if h.Seq == b.Head.Seq {
			return h.Hash == b.Head.Hash
		}
		if h.Seq < b.Head.Seq {
			return true
		}
	}
	return logSeq >= b.Seq
}

// checkBarriers checks HD-11 a and b for a head. A chain needs the check for the head that was accepted before (own) and
// for every head after it. The heads before the accepted one need none: a barrier that was known when they were accepted
// was checked then, and one that is new names a head at or after the accepted one (then the chain must go on to it) or an
// earlier one, which the accepted head contradicts by its own position.
func checkBarriers(barriers []Barrier, h HeadRef, logSeq uint64, own bool) error {
	for _, b := range barriers {
		if !b.Admits(h, logSeq) {
			return &BarrierError{Barrier: b, Head: h, Own: own, Err: ErrFork}
		}
	}
	return nil
}

// checkAccepted checks HD-11 a and b for the accepted head, if there is one.
func (s *VaultState) checkAccepted(barriers []Barrier) error {
	cur, ok := s.Head()
	if !ok {
		return nil
	}
	return checkBarriers(barriers, cur, s.logSeq(), true)
}

// checkComplete checks HD-11 c: a chain that ends at end (ok: it has a head) reaches the head that each barrier names.
func checkComplete(barriers []Barrier, end HeadRef, ok, own bool) error {
	for _, b := range barriers {
		if b.Head == nil {
			continue
		}
		if !ok || end.Seq < b.Head.Seq { // without a head end.Seq is 0, which may be the named seq
			return &BarrierError{Barrier: b, Head: end, Empty: !ok, Own: own, Err: ErrMissing}
		}
	}
	return nil
}

// CheckBarriers checks the accepted state against every barrier of the usable vault log (HD-11), without new heads:
// ErrFork if the accepted head contradicts one, ErrMissing if the accepted chain ends before a named head. A writer
// calls it before it builds on the accepted head.
func (s *VaultState) CheckBarriers(a WriteAuthority) error {
	barriers, err := a.Barriers(s.vault)
	if err != nil {
		return err
	}
	if err := s.checkAccepted(barriers); err != nil {
		return err
	}
	cur, ok := s.Head()
	return checkComplete(barriers, cur, ok, true)
}

// End is the last head of a chain and its author.
type End struct {
	HeadRef
	Author ID
}

// CheckEnd checks the encoded heads after the accepted one as far as the signer of a barrier must know them (HD-12) and
// returns the end of the chain, or false for the empty one: link, signature, write right and position of every head
// (HD-2, HD-3, HD-4, HD-6) and every barrier of a (HD-11), also that the chain reaches the heads they name. It needs no
// blobs and no keys and does not ask whether a head still waits for the anchor of its author (AN-1): naming a head does
// not accept it. The state is never changed.
func (s *VaultState) CheckEnd(a WriteAuthority, heads [][]byte) (End, bool, error) {
	barriers, err := a.Barriers(s.vault)
	if err != nil {
		return End{}, false, err
	}
	if err := s.checkAccepted(barriers); err != nil {
		return End{}, false, err
	}
	w := s.clone()
	if err := w.links(a, barriers, heads, func(*SignedHead, Identity) {}); err != nil {
		return End{}, false, err
	}
	end, ok := w.Head()
	if err := checkComplete(barriers, end, ok, len(heads) == 0); err != nil {
		return End{}, false, err
	}
	if !ok {
		return End{}, false, nil
	}
	return End{HeadRef: end, Author: w.head.Author.Account}, true, nil
}

// links verifies encoded heads one after the other as successors of the working state (link), which advances with them,
// and passes each to visit.
func (s *VaultState) links(a WriteAuthority, barriers []Barrier, heads [][]byte, visit func(*SignedHead, Identity)) error {
	for _, b := range heads {
		sh, identity, err := s.link(a, barriers, b)
		if err != nil {
			return err
		}
		visit(sh, identity)
		s.advance(sh)
	}
	return nil
}

// WaitingHeads returns every encoded head after the accepted one that waits for the anchor of its author (AN-1), by seq:
// what an admin is shown before an entry about that author makes them usable (HD-12). Unlike Waiting, which names the
// first one per author, it needs neither blobs nor keys and checks the heads as CheckEnd does, without requiring that the
// chain reaches the named heads. The state is never changed.
func (s *VaultState) WaitingHeads(a WriteAuthority, heads [][]byte) ([]Waiting, error) {
	barriers, err := a.Barriers(s.vault)
	if err != nil {
		return nil, err
	}
	var out []Waiting
	pending := map[ID]obligation{}
	err = s.clone().links(a, barriers, heads, func(sh *SignedHead, identity Identity) {
		author := sh.Head.Author
		anchor(pending, sh.Head.Seq, author, identity)
		if _, waits := pending[author.Account]; !waits {
			out = slices.DeleteFunc(out, func(w Waiting) bool { return w.Account == author.Account })
			return
		}
		out = append(out, Waiting{Account: author.Account, Seq: sh.Head.Seq})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// TriplesAt returns the triples of the head ref from the steps of a chain that begins at the vault's first head, or false
// if the steps do not prove them. The changes are hints of the server; the item hash of the head, which ref fixes,
// authenticates the result (HD-7). Nothing is said about the heads before it.
func TriplesAt(steps []Step, ref HeadRef) ([]Triple, bool) {
	s := NewVaultState(ID{})
	for _, st := range steps {
		for _, t := range st.Changes {
			s.triples[t.Item] = t
		}
		sh, err := DecodeSignedHead(st.Head)
		if err != nil {
			return nil, false
		}
		if sh.HeadHash == ref.Hash {
			out := s.Triples()
			return out, ItemsHash(out) == sh.Head.Items
		}
	}
	return nil, false
}
