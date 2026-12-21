package tlog

import (
	"bytes"
	"encoding/hex"
	"errors"
	"slices"
	"testing"

	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"

	"github.com/WayneNani/symbolon/core/crypto"
)

// naiveMTH is MTH of RFC 9162 §2.1.1 written directly from the definition, over leaf inputs.
func naiveMTH(inputs [][]byte) Hash {
	switch len(inputs) {
	case 0:
		return crypto.Hash()
	case 1:
		return crypto.Hash([]byte{0}, inputs[0])
	}
	k := 1
	for k*2 < len(inputs) {
		k *= 2
	}
	l, r := naiveMTH(inputs[:k]), naiveMTH(inputs[k:])
	return crypto.Hash([]byte{1}, l[:], r[:])
}

func inputs(n int) [][]byte {
	out := make([][]byte, n)
	for i := range out {
		out[i] = []byte{byte(i), byte(i >> 8), 0x5a}
	}
	return out
}

func leafHashes(in [][]byte) []Hash {
	out := make([]Hash, len(in))
	for i, b := range in {
		out[i] = LeafHash(b)
	}
	return out
}

func h(s string) Hash {
	var out Hash
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	copy(out[:], b)
	return out
}

// The RFC 6962 reference vectors of the certificate-transparency test suite: the roots of the first n of eight leaf
// inputs.
func TestRootVectors(t *testing.T) {
	in := [][]byte{{}, {0x00}, {0x10}, {0x20, 0x21}, {0x30, 0x31}, {0x40, 0x41, 0x42, 0x43},
		{0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57},
		{0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f}}
	roots := []string{
		"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
		"fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
		"aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
		"d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
		"4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
		"76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
		"ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
		"5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
	}
	lh := leafHashes(in)
	for n := range roots {
		if got := Root(lh[:n]); got != h(roots[n]) {
			t.Fatalf("root of %d leaves: %x", n, got)
		}
	}
	if EmptyRoot() != h(roots[0]) {
		t.Fatal("empty root")
	}
}

// Root, the frontier and the naive definition agree for every size up to 70.
func TestRootAndFrontier(t *testing.T) {
	in := inputs(70)
	lh := leafHashes(in)
	var f Frontier
	if f.Root() != EmptyRoot() {
		t.Fatal("empty frontier")
	}
	for n := 0; n <= len(in); n++ {
		want := naiveMTH(in[:n])
		if got := Root(lh[:n]); got != want {
			t.Fatalf("Root(%d)", n)
		}
		if f.Size() != uint64(n) || f.Root() != want {
			t.Fatalf("frontier at %d", n)
		}
		g, err := NewFrontier(f.Size(), f.Nodes())
		if err != nil || g.Root() != want {
			t.Fatalf("NewFrontier at %d: %v", n, err)
		}
		if n < len(in) {
			f.Append(lh[n])
		}
	}
}

func TestNewFrontierRejectsWrongNodeCount(t *testing.T) {
	for _, tc := range []struct {
		size  uint64
		nodes int
	}{{0, 1}, {1, 0}, {3, 1}, {3, 3}, {4, 2}} {
		if _, err := NewFrontier(tc.size, make([]Hash, tc.nodes)); !errors.Is(err, ErrMalformed) {
			t.Fatalf("%+v: %v", tc, err)
		}
	}
	// The frontier owns its nodes.
	nodes := []Hash{{1}}
	f, err := NewFrontier(1, nodes)
	if err != nil {
		t.Fatal(err)
	}
	nodes[0][0] = 9
	if f.Root() != (Hash{1}) {
		t.Fatal("frontier shares the caller's slice")
	}
	out := f.Nodes()
	out[0][0] = 7
	if f.Root() != (Hash{1}) {
		t.Fatal("Nodes shares the frontier's slice")
	}
}

func TestInclusionProofs(t *testing.T) {
	lh := leafHashes(inputs(40))
	for n := 1; n <= len(lh); n++ {
		root := Root(lh[:n])
		for i := range n {
			p, err := InclusionProof(lh[:n], uint64(i))
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(p, refPath(uint64(i), lh[:n])) {
				t.Fatalf("size %d index %d: not RFC 9162's PATH", n, i)
			}
			if err := VerifyInclusion(lh[i], uint64(i), uint64(n), p, root); err != nil {
				t.Fatalf("size %d index %d: %v", n, i, err)
			}
			mutateInclusion(t, lh, i, n, p, root)
		}
	}
	if _, err := InclusionProof(lh[:3], 3); !errors.Is(err, ErrProof) {
		t.Fatal("index beyond the tree")
	}
	if _, err := InclusionProof(nil, 0); !errors.Is(err, ErrProof) {
		t.Fatal("empty tree")
	}
}

// mutateInclusion checks that every change of a valid inclusion proof is rejected.
func mutateInclusion(t *testing.T, lh []Hash, i, n int, p []Hash, root Hash) {
	t.Helper()
	bad := func(what string, leaf Hash, index, size uint64, proof []Hash, r Hash) {
		t.Helper()
		if err := VerifyInclusion(leaf, index, size, proof, r); !errors.Is(err, ErrProof) {
			t.Fatalf("size %d index %d: %s accepted", n, i, what)
		}
		if refVerifyInclusion(leaf, index, size, proof, r) {
			t.Fatalf("size %d index %d: %s accepted by the reference", n, i, what)
		}
	}
	other := lh[(i+1)%len(lh)]
	bad("other leaf", other, uint64(i), uint64(n), p, root)
	bad("other root", lh[i], uint64(i), uint64(n), p, NodeHash(root, root))
	bad("index = size", lh[i], uint64(n), uint64(n), p, root)
	bad("extra hash", lh[i], uint64(i), uint64(n), append(clone(p), root), root)
	if n > 1 {
		bad("other index", lh[i], uint64((i+1)%n), uint64(n), p, root)
		bad("truncated", lh[i], uint64(i), uint64(n), p[:len(p)-1], root)
		for j := range p {
			q := clone(p)
			q[j][31] ^= 1
			bad("flipped hash", lh[i], uint64(i), uint64(n), q, root)
		}
	}
	if n > 2 {
		bad("smaller tree", lh[i], uint64(i)%uint64(n-1), uint64(n-1), p, Root(lh[:n-1]))
	}
}

func clone(p []Hash) []Hash { return append([]Hash(nil), p...) }

func TestVerifyInclusionBounds(t *testing.T) {
	if err := VerifyInclusion(Hash{}, 0, 1, make([]Hash, MaxProof+1), Hash{}); !errors.Is(err, ErrProof) {
		t.Fatal("over-long proof")
	}
	// A single leaf with an empty proof is its own root.
	if err := VerifyInclusion(Hash{7}, 0, 1, nil, Hash{7}); err != nil {
		t.Fatal(err)
	}
	if err := VerifyInclusion(Hash{7}, 0, 2, nil, Hash{7}); !errors.Is(err, ErrProof) {
		t.Fatal("missing path accepted")
	}
	// The largest tree: a leaf at the last index of 2^63 leaves takes a 63-hash path; a proof of MaxProof hashes
	// has the wrong length.
	if err := VerifyInclusion(Hash{}, 1<<62, 1<<63, make([]Hash, MaxProof), Hash{}); !errors.Is(err, ErrProof) {
		t.Fatal("proof beyond the tree height")
	}
}

func TestConsistencyProofs(t *testing.T) {
	lh := leafHashes(inputs(41))
	for n := 0; n < len(lh); n++ {
		rootN := Root(lh[:n])
		for m := 0; m <= n; m++ {
			rootM := Root(lh[:m])
			p, err := ConsistencyProof(lh[:n], uint64(m))
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(p, refProof(uint64(m), lh[:n])) {
				t.Fatalf("%d → %d: not RFC 9162's PROOF", m, n)
			}
			if err := VerifyConsistency(uint64(m), uint64(n), rootM, rootN, p); err != nil {
				t.Fatalf("%d → %d: %v", m, n, err)
			}
			mutateConsistency(t, lh, m, n, p, rootM, rootN)
		}
	}
	if _, err := ConsistencyProof(lh[:3], 4); !errors.Is(err, ErrProof) {
		t.Fatal("m beyond the tree")
	}
}

// mutateConsistency checks that every change of a valid consistency proof is rejected.
func mutateConsistency(t *testing.T, lh []Hash, m, n int, p []Hash, rootM, rootN Hash) {
	t.Helper()
	bad := func(what string, a, b uint64, ra, rb Hash, proof []Hash) {
		t.Helper()
		if err := VerifyConsistency(a, b, ra, rb, proof); !errors.Is(err, ErrProof) {
			t.Fatalf("%d → %d: %s accepted", m, n, what)
		}
		if refVerifyConsistency(a, b, ra, rb, proof) {
			t.Fatalf("%d → %d: %s accepted by the reference", m, n, what)
		}
	}
	other := NodeHash(rootM, rootN)
	bad("other old root", uint64(m), uint64(n), other, rootN, p)
	bad("extra hash", uint64(m), uint64(n), rootM, rootN, append(clone(p), rootN))
	if m > 0 {
		bad("other new root", uint64(m), uint64(n), rootM, other, p)
	}
	if len(p) > 0 {
		bad("truncated", uint64(m), uint64(n), rootM, rootN, p[:len(p)-1])
		for j := range p {
			q := clone(p)
			q[j][0] ^= 0x80
			bad("flipped hash", uint64(m), uint64(n), rootM, rootN, q)
		}
	}
	if m > 0 {
		bad("larger new tree", uint64(m), uint64(n+1), rootM, Root(lh[:n+1]), p)
	}
	if m > 1 {
		bad("smaller old size", uint64(m-1), uint64(n), Root(lh[:m-1]), rootN, p)
	}
	if m < n {
		bad("swapped", uint64(n), uint64(m), rootN, rootM, p)
	}
}

func TestVerifyConsistencyEdges(t *testing.T) {
	lh := leafHashes(inputs(8))
	r3, r8 := Root(lh[:3]), Root(lh)
	for _, tc := range []struct {
		name   string
		m, n   uint64
		rm, rn Hash
		proof  []Hash
		ok     bool
	}{
		{"empty to empty", 0, 0, EmptyRoot(), EmptyRoot(), nil, true},
		{"empty to an empty tree with another root", 0, 0, EmptyRoot(), r8, nil, false},
		{"empty to tree", 0, 8, EmptyRoot(), r8, nil, true},
		{"empty with a proof", 0, 8, EmptyRoot(), r8, []Hash{r8}, false},
		{"empty with another root", 0, 8, r3, r8, nil, false},
		{"equal sizes", 8, 8, r8, r8, nil, true},
		{"equal sizes with a proof", 8, 8, r8, r8, []Hash{r8}, false},
		{"equal sizes, other roots", 8, 8, r3, r8, nil, false},
		{"empty proof", 3, 8, r3, r8, nil, false},
		{"old larger", 8, 3, r8, r3, nil, false},
		{"over-long", 3, 8, r3, r8, make([]Hash, MaxProof+1), false},
	} {
		err := VerifyConsistency(tc.m, tc.n, tc.rm, tc.rn, tc.proof)
		if tc.ok != (err == nil) {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if err != nil && !errors.Is(err, ErrProof) {
			t.Fatalf("%s: %v", tc.name, err)
		}
	}
	// A proof longer than the tree's height has the wrong length.
	p, _ := ConsistencyProof(lh, 3)
	long := append(clone(p), make([]Hash, 8)...)
	if err := VerifyConsistency(3, 8, r3, r8, long); !errors.Is(err, ErrProof) {
		t.Fatal("proof beyond the tree height")
	}
}

func TestRefSplit(t *testing.T) {
	for _, tc := range [][2]uint64{{2, 1}, {3, 2}, {4, 2}, {5, 4}, {8, 4}, {9, 8}, {1 << 40, 1 << 39}, {1<<40 + 1, 1 << 40}} {
		if got := refSplit(tc[0]); got != tc[1] {
			t.Fatalf("refSplit(%d) = %d", tc[0], got)
		}
	}
}

// The hasher handed to the library is RFC 6962's (the library's own SHA-256 hasher) byte for byte.
func TestHasherIsRFC6962(t *testing.T) {
	ref := rfc6962.DefaultHasher
	var h hasher
	if h.Size() != ref.Size() || !bytes.Equal(h.EmptyRoot(), ref.EmptyRoot()) {
		t.Fatal("size or empty root")
	}
	for _, in := range inputs(5) {
		if !bytes.Equal(h.HashLeaf(in), ref.HashLeaf(in)) {
			t.Fatalf("leaf %x", in)
		}
		l, r := LeafHash(in), LeafHash(append(in, 1))
		if !bytes.Equal(h.HashChildren(l[:], r[:]), ref.HashChildren(l[:], r[:])) {
			t.Fatalf("children of %x", in)
		}
		if n := NodeHash(l, r); !bytes.Equal(h.HashChildren(l[:], r[:]), n[:]) {
			t.Fatal("NodeHash")
		}
	}
}

func TestMustPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("must did not panic")
		}
	}()
	must(0, ErrMalformed)
}

func TestErrorString(t *testing.T) {
	if ErrProof.Error() != "tlog: proof does not verify" {
		t.Fatal(ErrProof.Error())
	}
}

// Mutant killers for the boundaries of the verifiers: inputs that only the targeted check refuses.
func TestVerifierBoundaries(t *testing.T) {
	a, b := Hash{1}, Hash{2}
	// index beyond a one-leaf tree with an empty path: only the index check refuses it.
	if err := VerifyInclusion(a, 5, 1, nil, a); !errors.Is(err, ErrProof) {
		t.Fatal("index beyond the size")
	}
	if _, err := InclusionProof([]Hash{a, b, a}, 5); !errors.Is(err, ErrProof) {
		t.Fatal("proof for an index beyond the leaves")
	}
	// m > n with a proof that the algorithm would accept for the swapped sizes.
	if err := VerifyConsistency(3, 2, a, NodeHash(a, b), []Hash{a, b}); !errors.Is(err, ErrProof) {
		t.Fatal("shrinking tree")
	}
	// A proof that is too short but whose roots match the lie.
	if err := VerifyConsistency(1, 3, a, NodeHash(a, b), []Hash{b}); !errors.Is(err, ErrProof) {
		t.Fatal("short proof")
	}
}

// A proof of any length is refused without hashing (longer than MaxProof, or not the length the sizes determine).
func TestLongProofs(t *testing.T) {
	huge := make([]Hash, 1<<16)
	if err := VerifyInclusion(Hash{}, 0, 1<<63, huge, Hash{}); !errors.Is(err, ErrProof) {
		t.Fatal("inclusion")
	}
	if err := VerifyConsistency(3, 1<<63, Hash{}, Hash{}, huge); !errors.Is(err, ErrProof) {
		t.Fatal("consistency")
	}
	// The bound comes first: an over-long proof is not even converted for the library.
	if n := testing.AllocsPerRun(10, func() { _ = VerifyInclusion(Hash{}, 0, 1<<63, huge, Hash{}) }); n != 0 {
		t.Fatalf("inclusion: %v allocations", n)
	}
	if n := testing.AllocsPerRun(10, func() { _ = VerifyConsistency(3, 1<<63, Hash{}, Hash{}, huge) }); n != 0 {
		t.Fatalf("consistency: %v allocations", n)
	}
}

// A proof of exactly MaxProof hashes is valid in a tree of more than 2^63 leaves: the first leaf's path and the
// consistency proof from the one-leaf tree have 64 hashes there.
func TestMaxProofReached(t *testing.T) {
	const size = 1<<63 + 1
	p := make([]Hash, MaxProof)
	for i := range p {
		p[i] = Hash{byte(i)}
	}
	leaf := Hash{0xaa}
	root, err := proof.RootFromInclusionProof(hasher{}, 0, size, leaf[:], raw(p))
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyInclusion(leaf, 0, size, p, Hash(root)); err != nil {
		t.Fatal(err)
	}
	if !refVerifyInclusion(leaf, 0, size, p, Hash(root)) {
		t.Fatal("reference")
	}
	if err := VerifyConsistency(1, size, leaf, Hash(root), p); err != nil {
		t.Fatal(err)
	}
	if !refVerifyConsistency(1, size, leaf, Hash(root), p) {
		t.Fatal("reference consistency")
	}
}

// TestTree: a tree built leaf by leaf yields, at every size up to its own, the roots and consistency proofs that
// the leaves themselves yield; sizes beyond it are ErrProof.
func TestTree(t *testing.T) {
	lh := leafHashes(inputs(41))
	var tr Tree
	for n := 0; n <= len(lh); n++ {
		if tr.Size() != uint64(n) {
			t.Fatalf("size %d, want %d", tr.Size(), n)
		}
		for k := 0; k <= n; k++ {
			if r, err := tr.Root(uint64(k)); err != nil || r != Root(lh[:k]) {
				t.Fatalf("root at %d of %d: %v", k, n, err)
			}
			if k > 0 && Root(lh[:k]) != refMTH(lh[:k]) {
				t.Fatalf("root at %d is not RFC 9162's MTH", k)
			}
			for m := 0; m <= k; m++ {
				got, err := tr.ConsistencyProof(uint64(m), uint64(k))
				if err != nil {
					t.Fatal(err)
				}
				if !slices.Equal(got, refProof(uint64(m), lh[:k])) {
					t.Fatalf("proof %d → %d of %d", m, k, n)
				}
			}
			for i := range k {
				got, err := tr.InclusionProof(uint64(i), uint64(k))
				if err != nil || !slices.Equal(got, refPath(uint64(i), lh[:k])) {
					t.Fatalf("inclusion of %d in %d of %d: %v", i, k, n, err)
				}
			}
			if _, err := tr.InclusionProof(uint64(k), uint64(k)); !errors.Is(err, ErrProof) {
				t.Fatal("inclusion of an index beyond the size")
			}
		}
		if _, err := tr.Root(uint64(n + 1)); !errors.Is(err, ErrProof) {
			t.Fatal("root beyond the tree")
		}
		if _, err := tr.ConsistencyProof(1, uint64(n+1)); !errors.Is(err, ErrProof) {
			t.Fatal("proof beyond the tree")
		}
		if _, err := tr.InclusionProof(0, uint64(n+1)); !errors.Is(err, ErrProof) {
			t.Fatal("inclusion proof beyond the tree")
		}
		if n < len(lh) {
			tr.Append(lh[n])
		}
	}
	if _, err := tr.ConsistencyProof(5, 4); !errors.Is(err, ErrProof) {
		t.Fatal("old size beyond the new one")
	}
}
