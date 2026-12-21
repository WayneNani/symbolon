package tlog

import "math/bits"

// The algorithms of RFC 9162 §2.1 written out from the text: the reference that the library's proofs and verdicts
// are compared with (until 2026-12-21 they were this package's own code). They work on leaf hashes and use NodeHash
// only, so a difference in the library's tree arithmetic or ordering shows up here.

// refSplit returns the largest power of two smaller than n (n ≥ 2).
func refSplit(n uint64) uint64 { return uint64(1) << (bits.Len64(n-1) - 1) }

// refMTH is MTH for a non-empty list.
func refMTH(d []Hash) Hash {
	if len(d) == 1 {
		return d[0]
	}
	k := refSplit(uint64(len(d)))
	return NodeHash(refMTH(d[:k]), refMTH(d[k:]))
}

// refPath is PATH(m, D[n]) of §2.1.3.1.
func refPath(m uint64, d []Hash) []Hash {
	n := uint64(len(d))
	if n == 1 {
		return nil
	}
	k := refSplit(n)
	if m < k {
		return append(refPath(m, d[:k]), refMTH(d[k:]))
	}
	return append(refPath(m-k, d[k:]), refMTH(d[:k]))
}

// refProof is PROOF(m, D[n]) of §2.1.4.1 (nil for m = 0).
func refProof(m uint64, d []Hash) []Hash {
	if m == 0 {
		return nil
	}
	return refSubproof(m, d, true)
}

func refSubproof(m uint64, d []Hash, whole bool) []Hash {
	n := uint64(len(d))
	if m == n {
		if whole {
			return nil
		}
		return []Hash{refMTH(d)}
	}
	k := refSplit(n)
	if m <= k {
		return append(refSubproof(m, d[:k], whole), refMTH(d[k:]))
	}
	return append(refSubproof(m-k, d[k:], false), refMTH(d[:k]))
}

// refLeftward reports whether the proof hash is the left sibling: LSB(fn) is set or fn equals sn.
func refLeftward(fn, sn uint64) bool { return fn&1 == 1 || fn == sn }

// refShiftEven right-shifts fn and sn until LSB(fn) is set (fn ≠ 0).
func refShiftEven(fn, sn uint64) (uint64, uint64) {
	for fn&1 == 0 {
		fn, sn = fn>>1, sn>>1
	}
	return fn, sn
}

// refVerifyInclusion is the verification of §2.1.3.2.
func refVerifyInclusion(leaf Hash, index, size uint64, proof []Hash, root Hash) bool {
	if index >= size {
		return false
	}
	fn, sn := index, size-1
	r := leaf
	for _, p := range proof {
		if sn == 0 {
			return false
		}
		if refLeftward(fn, sn) {
			r = NodeHash(p, r)
			fn, sn = refShiftEven(fn, sn)
		} else {
			r = NodeHash(r, p)
		}
		fn, sn = fn>>1, sn>>1
	}
	return sn == 0 && r == root
}

// refVerifyConsistency is the verification of §2.1.4.2, with this package's rules for the empty tree and equal sizes.
func refVerifyConsistency(m, n uint64, rootM, rootN Hash, proof []Hash) bool {
	switch {
	case m > n:
		return false
	case m == 0:
		return len(proof) == 0 && rootM == EmptyRoot() && (n != 0 || rootN == EmptyRoot())
	case m == n:
		return len(proof) == 0 && rootM == rootN
	case len(proof) == 0:
		return false
	}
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
			return false
		}
		if refLeftward(fn, sn) {
			fr = NodeHash(c, fr)
			sr = NodeHash(c, sr)
			fn, sn = refShiftEven(fn, sn)
		} else {
			sr = NodeHash(sr, c)
		}
		fn, sn = fn>>1, sn>>1
	}
	return sn == 0 && fr == rootM && sr == rootN
}
