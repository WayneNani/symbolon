package tlog

import (
	"strings"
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

// FuzzParseNote: a note that parses encodes to the same bytes, has the expected origin and keeps the limits; evaluating
// it never panics.
func FuzzParseNote(f *testing.F) {
	n := testNote(f)
	f.Add(n.Encode())
	f.Add(Note{n.Checkpoint, n.Lines[:1]}.Encode())
	f.Add([]byte(testOrigin + "\n0\n47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\n\n— w AQAAAAA=\n"))
	log, w := NewVerifierKey(logSigner(f).Key()), witness(f, "witness.example/w1", 2, false)
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := ParseNote(b, testOrigin)
		if err != nil {
			return
		}
		if string(p.Encode()) != string(b) {
			t.Fatal("a note that parses encodes differently")
		}
		if len(b) > MaxNote || len(p.Lines) == 0 || len(p.Lines) > MaxNoteLines || p.Origin != testOrigin {
			t.Fatal("limits")
		}
		signed, err := p.CheckLog(log)
		if signed && (err != nil || p.Checkpoint != n.Checkpoint) {
			t.Fatal("a forged log line verifies")
		}
		if _, err := p.Cosigned(w, 1000); err == nil && p.Checkpoint != n.Checkpoint {
			t.Fatal("a forged co-signature verifies")
		}
	})
}

// FuzzParseVerifierKey: a key that parses has exactly one text form.
func FuzzParseVerifierKey(f *testing.F) {
	for _, typ := range []crypto.NoteKeyType{crypto.NoteEd25519, crypto.NoteCosignEd25519, crypto.NoteCosignMLDSA44} {
		f.Add(vkey(f, "witness.example/w1", typ, 2))
	}
	f.Fuzz(func(t *testing.T, s string) {
		k, err := ParseVerifierKey(s)
		if err != nil {
			return
		}
		if k.String() != s || len(s) > MaxVerifierKey {
			t.Fatal("a key that parses encodes differently")
		}
	})
}

// FuzzOrigin: an origin is a valid name of its generation, and its host gives the same origin again.
func FuzzOrigin(f *testing.F) {
	for _, s := range []string{"https://vault.example.org/", "http://LOCALHOST:8080", "https://[2001:DB8::1]:443", "https://[::ffff:1.2.3.4]"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, server string) {
		o, err := Origin(server, 7)
		if err != nil {
			return
		}
		host, ok := strings.CutSuffix(o, "/symbolon-tlog/7")
		if !ok || !crypto.ValidNoteName(o) {
			t.Fatalf("%q: %q", server, o)
		}
		if strings.HasPrefix(strings.ToLower(server), "https") {
			if again, err := Origin("https://"+host, 7); err != nil || again != o {
				t.Fatalf("%q: %q, then %q, %v", server, o, again, err)
			}
		}
	})
}
