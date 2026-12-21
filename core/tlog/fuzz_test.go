package tlog

import (
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
)

func FuzzDecodeLeaf(f *testing.F) {
	f.Add(NewLeaf(acct(1), 300, Hash{1}).Encode())
	f.Add([]byte{0xa0})
	f.Fuzz(func(t *testing.T, b []byte) {
		l, err := DecodeLeaf(b)
		if err != nil {
			return
		}
		if string(l.Encode()) != string(b) {
			t.Fatal("accepted a non-canonical leaf")
		}
	})
}

func FuzzDecodeCosig(f *testing.F) {
	k := crypto.GenerateAuthorityKeys()
	hd := NewHead("o", 1, Hash{})
	f.Add(Cosign(k, hd, 1).Encode())
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := DecodeCosig(b)
		if err != nil {
			return
		}
		_, _ = c.Kid()
		_, _ = c.Verify(hd)
	})
}

func FuzzDecodeWitnessState(f *testing.F) {
	f.Add(NewWitnessState("https://vault.example.org").Encode())
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := DecodeWitnessState(b)
		if err != nil {
			return
		}
		if string(s.Encode()) != string(b) {
			t.Fatal("accepted a non-canonical state")
		}
	})
}

// proofFrom cuts fuzz bytes into hashes (at most MaxProof + 1, so that the bound is reached).
func proofFrom(b []byte) []Hash {
	var out []Hash
	for len(b) >= 32 {
		if len(out) > MaxProof {
			break
		}
		var x Hash
		copy(x[:], b)
		out = append(out, x)
		b = b[32:]
	}
	return out
}

func FuzzVerifyConsistency(f *testing.F) {
	lh := leafHashes(inputs(13))
	p, _ := ConsistencyProof(lh, 5)
	var seed []byte
	for _, x := range p {
		seed = append(seed, x[:]...)
	}
	f.Add(uint64(5), uint64(13), seed)
	f.Add(uint64(0), uint64(0), []byte(nil))
	f.Fuzz(func(t *testing.T, m, n uint64, b []byte) {
		proof := proofFrom(b)
		m, n = m%64, n%64
		if n > uint64(len(lh)) {
			n = uint64(len(lh))
		}
		rootM, rootN := Root(lh[:min(m, n)]), Root(lh[:n])
		err := VerifyConsistency(m, n, rootM, rootN, proof)
		// The library's verdict is RFC 9162's (the reference of reference_test.go).
		if (err == nil) != refVerifyConsistency(m, n, rootM, rootN, proof) {
			t.Fatalf("%d → %d: verdict %v differs from the reference", m, n, err)
		}
		if err != nil {
			return
		}
		// An accepted proof must be the true relation: the old tree is a prefix of the new one.
		if m > n {
			t.Fatal("accepted a shrinking tree")
		}
	})
}

func FuzzVerifyInclusion(f *testing.F) {
	lh := leafHashes(inputs(13))
	p, _ := InclusionProof(lh, 6)
	var seed []byte
	for _, x := range p {
		seed = append(seed, x[:]...)
	}
	f.Add(uint64(6), seed)
	f.Fuzz(func(t *testing.T, index uint64, b []byte) {
		index %= 16
		proof, root := proofFrom(b), Root(lh)
		err := VerifyInclusion(lh[index%13], index, 13, proof, root)
		if (err == nil) != refVerifyInclusion(lh[index%13], index, 13, proof, root) {
			t.Fatalf("index %d: verdict %v differs from the reference", index, err)
		}
		if err == nil {
			if index >= 13 {
				t.Fatal("accepted an index beyond the tree")
			}
		}
	})
}

func FuzzExtend(f *testing.F) {
	f.Add(NewLeaf(acct(1), 0, Hash{1}).Encode(), NewLeaf(acct(1), 0, Hash{2}).Encode())
	f.Fuzz(func(t *testing.T, a, b []byte) {
		la, errA := DecodeLeaf(a)
		lb, errB := DecodeLeaf(b)
		if errA != nil {
			return
		}
		if errB != nil {
			return
		}
		v := NewView()
		out, err := v.Extend(NewHead("o", 2, Root([]Hash{la.Hash(), lb.Hash()})), [][]byte{a, b})
		if err != nil {
			t.Fatal(err)
		}
		if err := out.Check(); err != nil {
			t.Fatal(err)
		}
	})
}
