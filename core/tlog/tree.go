package tlog

import (
	"github.com/transparency-dev/merkle/compact"
	"github.com/transparency-dev/merkle/proof"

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
	ErrUncosigned  Error = "tlog: a signature line of the co-signer is missing"
	ErrAhead       Error = "tlog: co-signature time too far ahead"
	ErrSpread      Error = "tlog: co-signature times of one co-signer too far apart"
)

// MaxProof is the most hashes an inclusion or consistency proof of a tree of fewer than 2^64 leaves has (spec 20
// §7, the wire limit). The verifiers refuse a longer proof before they look at it; the library refuses any proof
// whose length is not the one the sizes determine before it hashes.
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

// hasher is the tree hashing of RFC 9162 §2.1.1 (the same as RFC 6962's) as the merkle.LogHasher of
// github.com/transparency-dev/merkle, over core/crypto's SHA-256. The library does the tree and proof arithmetic;
// every hash it computes comes from here.
type hasher struct{}

func (hasher) EmptyRoot() []byte            { r := EmptyRoot(); return r[:] }
func (hasher) HashLeaf(input []byte) []byte { r := LeafHash(input); return r[:] }
func (hasher) HashChildren(left, right []byte) []byte {
	r := crypto.Hash([]byte{nodePrefix}, left, right)
	return r[:]
}
func (hasher) Size() int { return crypto.HashSize }

// ranges builds the compact ranges of Frontier and Tree.
var ranges = &compact.RangeFactory{Hash: hasher{}.HashChildren}

// Root returns MTH(leaves) over leaf hashes (RFC 9162 §2.1.1).
func Root(leaves []Hash) Hash {
	var f Frontier
	for _, l := range leaves {
		f.Append(l)
	}
	return f.Root()
}

// InclusionProof returns PATH(index, leaves) of RFC 9162 §2.1.3.1 for the tree of all given leaf hashes.
func InclusionProof(leaves []Hash, index uint64) ([]Hash, error) {
	t := treeOf(leaves)
	return t.InclusionProof(index, t.Size())
}

// ConsistencyProof returns PROOF(m, leaves) of RFC 9162 §2.1.4.1 from the tree of the first m leaves to the tree of
// all of them. m = 0 and m = len(leaves) give an empty proof; m beyond the leaves is ErrProof.
func ConsistencyProof(leaves []Hash, m uint64) ([]Hash, error) {
	t := treeOf(leaves)
	return t.ConsistencyProof(m, t.Size())
}

func treeOf(leaves []Hash) *Tree {
	t := new(Tree)
	for _, l := range leaves {
		t.Append(l)
	}
	return t
}

// Tree is a tree whose leaves are appended, with the root of every perfect subtree kept: levels[l][i] is the root
// of the leaves i·2^l ≤ index < (i+1)·2^l. The root and the inclusion and consistency proofs of every size up to its
// own come from O(log n) stored nodes instead of the leaves (the server's public proof API, TL-12): the library
// names the nodes, the tree looks them up. It keeps about two hashes per leaf.
type Tree struct {
	levels [][]Hash
	all    *compact.Range // the compact range of all leaves; it reports every perfect subtree it completes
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
	if t.all == nil {
		t.all = ranges.NewEmptyRange(0)
	}
	// The only error is a range of 2^64 - 1 leaves.
	_ = t.all.Append(leaf[:], t.store)
}

// store keeps a node the compact range completed; the nodes of one level come in the order of their index.
func (t *Tree) store(id compact.NodeID, h []byte) {
	for uint(len(t.levels)) <= id.Level {
		t.levels = append(t.levels, nil)
	}
	t.levels[id.Level] = append(t.levels[id.Level], Hash(h))
}

// nodes returns the hashes of stored nodes.
func (t *Tree) nodes(ids []compact.NodeID) [][]byte {
	out := make([][]byte, len(ids))
	for i, id := range ids {
		h := t.levels[id.Level][id.Index]
		out[i] = h[:]
	}
	return out
}

// Root returns the root of the tree of the first n leaves (ErrProof beyond the tree).
func (t *Tree) Root(n uint64) (Hash, error) {
	if n > t.Size() {
		return Hash{}, ErrProof
	}
	f := Frontier{r: must(ranges.NewRange(0, n, t.nodes(compact.RangeNodes(0, n, nil))))}
	return f.Root(), nil
}

// InclusionProof returns the inclusion proof of the leaf at index in the tree of the first n leaves, as the function
// of the same name over those n leaves (ErrProof for index ≥ n or n beyond the tree).
func (t *Tree) InclusionProof(index, n uint64) ([]Hash, error) {
	if n > t.Size() {
		return nil, ErrProof
	}
	if index >= n {
		return nil, ErrProof
	}
	return t.proof(must(proof.Inclusion(index, n))), nil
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
	return t.proof(must(proof.Consistency(m, n))), nil
}

// proof looks up the nodes the library names and hashes its ephemeral node from them.
func (t *Tree) proof(n proof.Nodes) []Hash {
	return hashes(must(n.Rehash(t.nodes(n.IDs), hasher{}.HashChildren)))
}

func hashes(b [][]byte) []Hash {
	out := make([]Hash, len(b))
	for i, h := range b {
		out[i] = Hash(h)
	}
	return out
}

func raw(p []Hash) [][]byte {
	out := make([][]byte, len(p))
	for i := range p {
		out[i] = p[i][:]
	}
	return out
}

// VerifyInclusion verifies an inclusion proof of the leaf hash at index in the tree of size leaves with the given
// root (RFC 9162 §2.1.3.2). Every failure is ErrProof.
func VerifyInclusion(leaf Hash, index, size uint64, p []Hash, root Hash) error {
	if len(p) > MaxProof {
		return ErrProof
	}
	l, r := leaf, root // the copies escape to the library, the arguments do not: no allocation before the bound
	return verdict(proof.VerifyInclusion(hasher{}, index, size, l[:], raw(p), r[:]))
}

// VerifyConsistency verifies a consistency proof from the tree of size m with root rootM to the tree of size n with
// root rootN (RFC 9162 §2.1.4.2). The empty tree (root EmptyRoot) is consistent with every tree (empty proof); equal
// sizes need an empty proof and equal roots, so the empty tree has only the empty root also as the newer tree. Every
// failure is ErrProof.
func VerifyConsistency(m, n uint64, rootM, rootN Hash, p []Hash) error {
	if len(p) > MaxProof {
		return ErrProof
	}
	if m == 0 {
		if err := emptyProof(p); err != nil {
			return err
		}
		if err := equal(rootM, EmptyRoot()); err != nil {
			return err
		}
		return emptyTree(n, rootN)
	}
	a, b := rootM, rootN // as in VerifyInclusion
	return verdict(proof.VerifyConsistency(hasher{}, m, n, raw(p), a[:], b[:]))
}

// verdict turns any error of the library into ErrProof.
func verdict(err error) error {
	if err != nil {
		return ErrProof
	}
	return nil
}

// emptyTree requires the empty root for a tree of size 0.
func emptyTree(n uint64, root Hash) error {
	if n != 0 {
		return nil
	}
	return equal(root, EmptyRoot())
}

func emptyProof(p []Hash) error {
	if len(p) != 0 {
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
// largest to the smallest, one per set bit of size. It extends a tree leaf by leaf and yields its root. The zero
// value is the empty tree; a copy shares its state (NewFrontier(f.Size(), f.Nodes()) is an independent one).
type Frontier struct {
	r *compact.Range
}

// NewFrontier returns the frontier of a tree of size leaves from its subtree roots; their number must be the number
// of set bits of size (ErrMalformed).
func NewFrontier(size uint64, nodes []Hash) (Frontier, error) {
	r, err := ranges.NewRange(0, size, raw(append([]Hash(nil), nodes...)))
	if err != nil {
		return Frontier{}, ErrMalformed
	}
	return Frontier{r: r}, nil
}

func (f *Frontier) rng() *compact.Range {
	if f.r == nil {
		f.r = ranges.NewEmptyRange(0)
	}
	return f.r
}

// Size returns the number of leaves.
func (f *Frontier) Size() uint64 { return f.rng().End() }

// Nodes returns a copy of the subtree roots.
func (f *Frontier) Nodes() []Hash { return hashes(f.rng().Hashes()) }

// Append adds a leaf hash.
func (f *Frontier) Append(leaf Hash) {
	// The only error is a range of 2^64 - 1 leaves.
	_ = f.rng().Append(leaf[:], nil)
}

// Root returns the root of the tree: the subtree roots folded from the right (EmptyRoot for no leaves).
func (f *Frontier) Root() Hash {
	r := must(f.rng().GetRootHash(nil)) // the range begins at 0
	if r == nil {
		return EmptyRoot()
	}
	return Hash(r)
}
