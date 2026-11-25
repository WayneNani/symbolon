package tlog

import (
	"math/bits"

	"github.com/WayneNani/symbolon/core/crypto"
)

// Hash is a SHA-256 value: a leaf hash, a node hash or a root.
type Hash = [crypto.HashSize]byte

// Error is the type of the sentinel errors of this package.
type Error string

// Error implements the error interface.
func (e Error) Error() string { return string(e) }

// Errors (see the package documentation).
const (
	ErrMalformed   Error = "tlog: malformed"
	ErrProof       Error = "tlog: proof does not verify"
	ErrRollback    Error = "tlog: tree rolled back"
	ErrSplit       Error = "tlog: tree head is not an extension of the view"
	ErrOrigin      Error = "tlog: tree head of another server"
	ErrSignature   Error = "tlog: co-signature does not verify"
	ErrTooLarge    Error = "tlog: view too large"
	ErrUnlogged    Error = "tlog: validated entries are not logged"
	ErrMismatch    Error = "tlog: validated entries differ from the logged ones"
	ErrConflict    Error = "tlog: conflicting leaves of a monitored account"
	ErrUnwitnessed Error = "tlog: entries not yet covered by enough witnesses"
)

// MaxProof is the most hashes an inclusion or consistency proof of a tree of fewer than 2^64 leaves has (spec 20
// §7, the wire limit). The verifiers need no check of their own: they stop with ErrProof once the path reaches the
// root (sn = 0), after at most 64 hashes, whatever the length of the proof.
const MaxProof = 64

// leafPrefix and nodePrefix are the domain separation bytes of RFC 9162 §2.1.1.
const (
	leafPrefix = 0x00
	nodePrefix = 0x01
)

// EmptyRoot returns MTH({}) = SHA-256("").
func EmptyRoot() Hash { return crypto.Hash() }

// LeafHash returns SHA-256(0x00 ‖ input).
func LeafHash(input []byte) Hash { return crypto.Hash([]byte{leafPrefix}, input) }

// NodeHash returns SHA-256(0x01 ‖ left ‖ right).
func NodeHash(left, right Hash) Hash { return crypto.Hash([]byte{nodePrefix}, left[:], right[:]) }

// split returns the largest power of two smaller than n (n ≥ 2), RFC 9162 §2.1.1.
func split(n uint64) uint64 { return uint64(1) << (bits.Len64(n-1) - 1) }

// Root returns MTH(leaves) over leaf hashes (RFC 9162 §2.1.1).
func Root(leaves []Hash) Hash {
	if len(leaves) == 0 {
		return EmptyRoot()
	}
	return mth(leaves)
}

// mth is MTH for a non-empty list.
func mth(d []Hash) Hash {
	n := uint64(len(d))
	if n == 1 {
		return d[0]
	}
	k := split(n)
	return NodeHash(mth(d[:k]), mth(d[k:]))
}

// InclusionProof returns PATH(index, leaves) of RFC 9162 §2.1.3.1 for the tree of all given leaf hashes.
func InclusionProof(leaves []Hash, index uint64) ([]Hash, error) {
	if index >= uint64(len(leaves)) {
		return nil, ErrProof
	}
	return path(index, leaves), nil
}

func path(m uint64, d []Hash) []Hash {
	n := uint64(len(d))
	if n == 1 {
		return nil
	}
	k := split(n)
	if m < k {
		return append(path(m, d[:k]), mth(d[k:]))
	}
	return append(path(m-k, d[k:]), mth(d[:k]))
}

// ConsistencyProof returns PROOF(m, leaves) of RFC 9162 §2.1.4.1 from the tree of the first m leaves to the tree of
// all of them. m = 0 and m = len(leaves) give an empty proof; m beyond the leaves is ErrProof.
func ConsistencyProof(leaves []Hash, m uint64) ([]Hash, error) {
	n := uint64(len(leaves))
	if m > n {
		return nil, ErrProof
	}
	if m == 0 {
		return nil, nil
	}
	return subproof(m, 0, n, true, func(start, k uint64) Hash { return mth(leaves[start : start+k]) }), nil
}

// subproof is SUBPROOF(m, D[start:start+n], whole) of RFC 9162 §2.1.4.1; hash returns MTH of the n leaves from start.
func subproof(m, start, n uint64, whole bool, hash func(start, n uint64) Hash) []Hash {
	if m == n {
		return complete(start, n, whole, hash)
	}
	k := split(n)
	if m <= k {
		return append(subproof(m, start, k, whole, hash), hash(start+k, n-k))
	}
	return append(subproof(m-k, start+k, n-k, false, hash), hash(start, k))
}

// complete ends a subproof at a subtree that equals the old tree's part: the old root itself needs no hash.
func complete(start, n uint64, whole bool, hash func(start, n uint64) Hash) []Hash {
	if whole {
		return nil
	}
	return []Hash{hash(start, n)}
}

// Tree is a tree whose leaves are appended, with the root of every perfect subtree kept: levels[l][i] is the root
// of the leaves i·2^l ≤ index < (i+1)·2^l. The root and consistency proofs of every size up to its own come from
// O(log² n) stored nodes instead of the leaves (the server's public proof API, TL-12). It keeps about two hashes per
// leaf.
type Tree struct {
	levels [][]Hash
}

// Size returns the number of leaves.
func (t *Tree) Size() uint64 {
	if len(t.levels) == 0 {
		return 0
	}
	return uint64(len(t.levels[0]))
}

// Append adds a leaf hash and the perfect subtrees it completes.
func (t *Tree) Append(leaf Hash) {
	node := leaf
	for l := 0; ; l++ {
		if l == len(t.levels) {
			t.levels = append(t.levels, nil)
		}
		t.levels[l] = append(t.levels[l], node)
		i := len(t.levels[l]) - 1
		if i%2 == 0 {
			return
		}
		node = NodeHash(t.levels[l][i-1], node)
	}
}

// Root returns the root of the tree of the first n leaves (ErrProof beyond the tree).
func (t *Tree) Root(n uint64) (Hash, error) {
	if n > t.Size() {
		return Hash{}, ErrProof
	}
	if n == 0 {
		return EmptyRoot(), nil
	}
	return t.mth(0, n), nil
}

// ConsistencyProof returns the consistency proof from the tree of the first m leaves to the tree of the first n, as
// the function of the same name over those n leaves (ErrProof for m > n or n beyond the tree).
func (t *Tree) ConsistencyProof(m, n uint64) ([]Hash, error) {
	if n > t.Size() {
		return nil, ErrProof
	}
	if m > n {
		return nil, ErrProof
	}
	if m == 0 {
		return nil, nil
	}
	return subproof(m, 0, n, true, t.mth), nil
}

// mth is MTH of the n ≥ 1 leaves from start. The callers split [0, size) as RFC 9162 does, so start is a multiple
// of the smallest power of two ≥ n: a perfect range is a stored node, any other splits into a stored left part and a
// smaller right one.
func (t *Tree) mth(start, n uint64) Hash {
	if bits.OnesCount64(n) == 1 {
		l := bits.TrailingZeros64(n)
		return t.levels[l][start>>l]
	}
	k := split(n)
	return NodeHash(t.mth(start, k), t.mth(start+k, n-k))
}

// VerifyInclusion verifies an inclusion proof of the leaf hash at index in the tree of size leaves with the given
// root (RFC 9162 §2.1.3.2). Every failure is ErrProof.
func VerifyInclusion(leaf Hash, index, size uint64, proof []Hash, root Hash) error {
	if index >= size {
		return ErrProof
	}
	fn, sn := index, size-1
	r := leaf
	for _, p := range proof {
		if sn == 0 {
			return ErrProof
		}
		if leftward(fn, sn) {
			r = NodeHash(p, r)
			fn, sn = shiftEven(fn, sn)
		} else {
			r = NodeHash(r, p)
		}
		fn, sn = fn>>1, sn>>1
	}
	if sn != 0 {
		return ErrProof
	}
	return equal(r, root)
}

// leftward reports whether the proof hash is the left sibling: LSB(fn) is set or fn equals sn (RFC 9162).
func leftward(fn, sn uint64) bool {
	if fn&1 == 1 {
		return true
	}
	return fn == sn
}

// shiftEven right-shifts fn and sn until LSB(fn) is set, if it is not set (RFC 9162 step 3 of the leftward case:
// "until either LSB(fn) is set or fn is 0"). The callers reach it only with fn odd, or with fn = sn ≠ 0 (they stop
// at sn = 0 before), so fn has a set bit and the loop ends; with LSB(fn) set it changes nothing.
func shiftEven(fn, sn uint64) (uint64, uint64) {
	for fn&1 == 0 {
		fn, sn = fn>>1, sn>>1
	}
	return fn, sn
}

// VerifyConsistency verifies a consistency proof from the tree of size m with root rootM to the tree of size n with
// root rootN (RFC 9162 §2.1.4.2). The empty tree (root EmptyRoot) is consistent with every tree (empty proof); equal
// sizes need an empty proof and equal roots, so the empty tree has only the empty root also as the newer tree. Every
// failure is ErrProof.
func VerifyConsistency(m, n uint64, rootM, rootN Hash, proof []Hash) error {
	if m > n {
		return ErrProof
	}
	if m == 0 {
		if err := emptyProof(proof); err != nil {
			return err
		}
		if err := equal(rootM, EmptyRoot()); err != nil {
			return err
		}
		return emptyTree(n, rootN)
	}
	if m == n {
		if err := emptyProof(proof); err != nil {
			return err
		}
		return equal(rootM, rootN)
	}
	if len(proof) == 0 {
		return ErrProof
	}
	// With m a power of two the old root itself starts the path (RFC 9162 step 2, without copying the proof).
	first, rest := proof[0], proof[1:]
	if bits.OnesCount64(m) == 1 {
		first, rest = rootM, proof
	}
	fn, sn := m-1, n-1
	for fn&1 == 1 {
		fn, sn = fn>>1, sn>>1
	}
	fr, sr := first, first
	for _, c := range rest {
		if sn == 0 {
			return ErrProof
		}
		if leftward(fn, sn) {
			fr = NodeHash(c, fr)
			sr = NodeHash(c, sr)
			fn, sn = shiftEven(fn, sn)
		} else {
			sr = NodeHash(sr, c)
		}
		fn, sn = fn>>1, sn>>1
	}
	if sn != 0 {
		return ErrProof
	}
	if err := equal(fr, rootM); err != nil {
		return err
	}
	return equal(sr, rootN)
}

// emptyTree requires the empty root for a tree of size 0.
func emptyTree(n uint64, root Hash) error {
	if n != 0 {
		return nil
	}
	return equal(root, EmptyRoot())
}

func emptyProof(proof []Hash) error {
	if len(proof) != 0 {
		return ErrProof
	}
	return nil
}

func equal(a, b Hash) error {
	if a != b {
		return ErrProof
	}
	return nil
}

// Frontier is the compact range [0, size) of a tree (RFC 9162 §2.1.2): the roots of its perfect subtrees from the
// largest to the smallest, one per set bit of size. It extends a tree leaf by leaf and yields its root.
type Frontier struct {
	size  uint64
	nodes []Hash
}

// NewFrontier returns the frontier of a tree of size leaves from its subtree roots; their number must be the number
// of set bits of size (ErrMalformed).
func NewFrontier(size uint64, nodes []Hash) (Frontier, error) {
	if len(nodes) != bits.OnesCount64(size) {
		return Frontier{}, ErrMalformed
	}
	return Frontier{size: size, nodes: append([]Hash(nil), nodes...)}, nil
}

// Size returns the number of leaves.
func (f *Frontier) Size() uint64 { return f.size }

// Nodes returns a copy of the subtree roots.
func (f *Frontier) Nodes() []Hash { return append([]Hash(nil), f.nodes...) }

// Append adds a leaf hash.
func (f *Frontier) Append(leaf Hash) {
	node := leaf
	for s := f.size; s&1 == 1; s >>= 1 {
		last := len(f.nodes) - 1
		node = NodeHash(f.nodes[last], node)
		f.nodes = f.nodes[:last]
	}
	f.nodes = append(f.nodes, node)
	f.size++
}

// Root returns the root of the tree: the subtree roots folded from the right (EmptyRoot for no leaves).
func (f *Frontier) Root() Hash {
	if f.size == 0 {
		return EmptyRoot()
	}
	last := len(f.nodes) - 1
	r := f.nodes[last]
	for i := last - 1; i >= 0; i-- {
		r = NodeHash(f.nodes[i], r)
	}
	return r
}
