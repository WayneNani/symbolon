package notediff

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/binary"
	"errors"
	"fmt"
	"testing"

	"github.com/transparency-dev/formats/log"
	fnote "github.com/transparency-dev/formats/note"
	"golang.org/x/mod/sumdb/note"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/tlog"
)

// TestOurSignatures: what Symbolon signs, the libraries verify, for every type, at the smallest and largest sizes and
// times. For type 0x06 that includes the empty ML-DSA context in the direction Symbolon → formats and x/mod.
func TestOurSignatures(t *testing.T) {
	logKey, co := keys(t)
	for _, size := range []uint64{0, 1, 20852, 1<<63 - 1} {
		for _, time := range []uint64{0, 1, 1<<63 - 1} {
			n := signed(t, checkpoint(size), time, append([]key{logKey}, co...)...)
			b := n.Encode()
			if _, _, ok := compareNote(t, b); !ok {
				t.Fatalf("size %d: own note refused", size)
			}
			var others []note.Verifier
			for _, k := range co {
				others = append(others, verifiers(t, k)["formats"])
			}
			cp, rest, opened, err := log.ParseCheckpoint(b, origin, verifiers(t, logKey)["x/mod"], others...)
			if err != nil || cp.Size != size || len(rest) != 0 || len(opened.Sigs) != 5 {
				t.Fatalf("size %d, time %d: formats: %v", size, time, err)
			}
			var xmod []note.Verifier
			for _, k := range append(co, logKey) {
				if v := verifiers(t, k)["x/mod"]; v != nil {
					xmod = append(xmod, v)
				}
			}
			if opened, err = note.Open(b, note.VerifierList(xmod...)); err != nil || len(opened.Sigs) != 3 {
				t.Fatalf("size %d, time %d: x/mod: %v", size, time, err)
			}
			for _, s := range opened.Sigs[1:] {
				if at, err := fnote.CoSigV1Timestamp(s); err != nil || uint64(at.Unix()) != time {
					t.Fatalf("time %d read as %v, %v", time, at, err)
				}
			}
		}
	}
}

// TestTheirSignatures: what the libraries sign, Symbolon verifies with the same time, for every type. For type 0x06
// that includes the empty ML-DSA context in the direction formats and x/mod → Symbolon.
func TestTheirSignatures(t *testing.T) {
	logKey, co := keys(t)
	for _, k := range append(co, logKey) {
		signers := map[string]func() (note.Signer, error){}
		if k.typ != crypto.NoteCosignEd25519 {
			signers["x/mod"] = func() (note.Signer, error) { return note.NewSigner(k.skey()) }
		}
		if k.typ != crypto.NoteEd25519 {
			signers["formats"] = func() (note.Signer, error) { return fnote.NewSignerForCosignatureV1(k.skey()) }
		}
		for lib, f := range signers {
			s, err := f() // the key ID in skey is ours: x/mod checks that the seed gives the same public key
			if err != nil {
				t.Fatalf("%s, type %d: %v", lib, k.typ, err)
			}
			if fmt.Sprintf("%s+%08x+", s.Name(), s.KeyHash()) != k.vkey[:len(k.name)+10] {
				t.Fatalf("%s, type %d: another public key", lib, k.typ)
			}
			b, err := note.Sign(&note.Note{Text: string(checkpoint(20852).Text())}, s)
			if err != nil {
				t.Fatalf("%s, type %d: %v", lib, k.typ, err)
			}
			n, _, ok := compareNote(t, b)
			if !ok {
				t.Fatalf("%s, type %d: note refused", lib, k.typ)
			}
			time, ok := verify(t, n, k.vkey, k.typ)
			if !ok {
				t.Fatalf("%s, type %d: signature refused", lib, k.typ)
			}
			if k.typ != crypto.NoteEd25519 && time < 1_700_000_000 {
				t.Fatalf("%s, type %d: time %d", lib, k.typ, time)
			}
		}
	}
	// formats signs subtrees with a given time: [0, size) is a checkpoint co-signature (CO-2, also at time 0).
	s, err := fnote.NewMLDSASigner(co[1].skey())
	if err != nil {
		t.Fatal(err)
	}
	c := checkpoint(7)
	for start, want := range map[uint64]bool{0: true, 1: false} { // CO-3: start is 0
		sig, err := s.SignSubtree(0, origin, start, 7, c.Root[:])
		if err != nil {
			t.Fatal(err)
		}
		n := tlog.Note{Checkpoint: c, Lines: []tlog.Line{{Name: w1, KeyID: signed(t, c, 0, co[1]).Lines[0].KeyID, Sig: sig}}}
		if _, ok := verify(t, n, co[1].vkey, co[1].typ); ok != want {
			t.Errorf("subtree [%d, 7) counts: %v", start, ok)
		}
	}
}

// cosignedSubtree writes CosignedSubtree of tlog-cosignature out by hand.
func cosignedSubtree(name string, time uint64, c tlog.Checkpoint) []byte {
	m := append([]byte("subtree/v1\n\x00"), byte(len(name)))
	m = binary.BigEndian.AppendUint64(append(m, name...), time)
	m = append(append(m, byte(len(c.Origin))), c.Origin...)
	m = binary.BigEndian.AppendUint64(m, 0)
	m = binary.BigEndian.AppendUint64(m, c.Size)
	return append(m, c.Root[:]...)
}

// TestMLDSAContext pins the empty context of CO-3, which tlog-cosignature does not state in words: with the same key over
// the same message, all three verifiers accept the signature with the empty context and refuse every other context, among
// them the one of Symbolon's hybrid signatures (01 §6).
func TestMLDSAContext(t *testing.T) {
	_, co := keys(t)
	k, c := co[1], checkpoint(20852)
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), k.seed)
	if err != nil {
		t.Fatal(err)
	}
	id := signed(t, c, 0, k).Lines[0].KeyID
	for ctx, want := range map[string]bool{"": true, "symbolon/v1": false, "subtree/v1\n\x00": false, "\x00": false} {
		raw, err := sk.Sign(nil, cosignedSubtree(w1, 1000, c), &mldsa.Options{Context: ctx})
		if err != nil {
			t.Fatal(err)
		}
		sig := append(binary.BigEndian.AppendUint64(nil, 1000), raw...)
		n := tlog.Note{Checkpoint: c, Lines: []tlog.Line{{Name: w1, KeyID: id, Sig: sig}}}
		if _, ok := verify(t, n, k.vkey, k.typ); ok != want {
			t.Errorf("context %q: Symbolon accepts: %v", ctx, ok)
		}
		for lib, v := range verifiers(t, k) {
			if ok := v.Verify(c.Text(), sig); ok != want {
				t.Errorf("context %q: %s accepts: %v", ctx, lib, ok)
			}
		}
	}
}

// TestTimeLimit: an expected difference. formats verifies times of 2^63 and more, x/mod and Symbolon (CP-3) do not.
func TestTimeLimit(t *testing.T) {
	_, co := keys(t)
	c := checkpoint(20852)
	for _, time := range []uint64{1<<63 - 1, 1 << 63, 1<<64 - 1} {
		ml, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), co[1].seed)
		if err != nil {
			t.Fatal(err)
		}
		mlSig, err := ml.Sign(nil, cosignedSubtree(w1, time, c), nil)
		if err != nil {
			t.Fatal(err)
		}
		msg := append(fmt.Appendf(nil, "cosignature/v1\ntime %d\n", time), c.Text()...)
		for i, raw := range [][]byte{ed25519.Sign(ed25519.NewKeyFromSeed(co[0].seed), msg), mlSig} {
			k := co[i]
			sig := append(binary.BigEndian.AppendUint64(nil, time), raw...)
			n := tlog.Note{Checkpoint: c, Lines: []tlog.Line{{Name: w1, KeyID: signed(t, c, 0, k).Lines[0].KeyID, Sig: sig}}}
			want := time < 1<<63
			if at, ok := verify(t, n, k.vkey, k.typ); ok != want || (ok && at != time) {
				t.Errorf("type %d, time %d: Symbolon %d, %v", k.typ, time, at, ok)
			}
			v := verifiers(t, k)
			if !v["formats"].Verify(c.Text(), sig) {
				t.Errorf("type %d, time %d: formats refuses", k.typ, time)
			}
			if x := v["x/mod"]; x != nil && x.Verify(c.Text(), sig) != want {
				t.Errorf("type %d, time %d: x/mod accepts: %v", k.typ, time, !want)
			}
		}
	}
}

// compareVerify compares the verdicts on every known key's line of a note both sides parse.
func compareVerify(t testing.TB, n tlog.Note, ks []key) {
	t.Helper()
	for _, k := range ks {
		for _, l := range n.Lines {
			id := tlog.NewVerifierKey(k.signer.Key()).String()[len(k.name)+1 : len(k.name)+9]
			if l.Name != k.name || fmt.Sprintf("%x", l.KeyID) != id {
				continue
			}
			_, ok := verify(t, n, k.vkey, k.typ)
			late := k.typ != crypto.NoteEd25519 && len(l.Sig) >= 8 && l.Sig[0] >= 0x80 // TestTimeLimit
			for lib, v := range verifiers(t, k) {
				if got := v.Verify(n.Text(), l.Sig); got != ok && (!late || !got) {
					t.Fatalf("type %d: Symbolon accepts: %v, %s: %v", k.typ, ok, lib, got)
				}
			}
		}
	}
}

// TestTampered compares the verdicts on signatures changed in every part, and on lines over another checkpoint.
func TestTampered(t *testing.T) {
	logKey, co := keys(t)
	all := append([]key{logKey}, co...)
	for i := range all {
		n := signed(t, checkpoint(20852), 1000, all...)
		good := n.Lines[i].Sig
		for _, at := range []int{0, 7, 8, 40, 63, len(good) - 1} {
			if at >= len(good) {
				continue
			}
			n.Lines[i].Sig = bytes.Clone(good)
			n.Lines[i].Sig[at] ^= 1
			if _, ok := verify(t, n, all[i].vkey, all[i].typ); ok {
				t.Fatalf("type %d: byte %d changed, still accepted", all[i].typ, at)
			}
			compareVerify(t, n, all)
		}
		for _, sig := range [][]byte{good[:1], good[:len(good)-1], append(bytes.Clone(good), 0)} {
			n.Lines[i].Sig = sig
			compareVerify(t, n, all)
		}
	}
	for _, edit := range []func(*tlog.Note){
		func(n *tlog.Note) { n.Size++ }, func(n *tlog.Note) { n.Root[0] ^= 1 },
	} {
		n := signed(t, checkpoint(20852), 1000, all...)
		edit(&n)
		compareVerify(t, n, all)
	}
}

// TestInvalidCosignerLine: an expected difference (CO-4). With an invalid line of a known co-signer x/mod's Open refuses
// the whole note, as signed-note asks (SHOULD); Symbolon does not count that co-signer and still counts the others. An
// invalid line of the log key makes the note malformed for both.
func TestInvalidCosignerLine(t *testing.T) {
	logKey, co := keys(t)
	n := signed(t, checkpoint(20852), 1000, append([]key{logKey}, co...)...)
	open := func() error {
		var vs []note.Verifier
		for _, k := range append(co, logKey) {
			for _, v := range verifiers(t, k) {
				vs = append(vs, v)
				break
			}
		}
		_, err := note.Open(n.Encode(), note.VerifierList(vs...))
		return err
	}
	if err := open(); err != nil {
		t.Fatal(err)
	}
	n.Lines[1].Sig[30] ^= 1 // w1, Ed25519
	var invalid *note.InvalidSignatureError
	if err := open(); !errors.As(err, &invalid) || invalid.Name != w1 {
		t.Fatalf("x/mod: %v", err)
	}
	for i, want := range map[int]error{0: tlog.ErrSignature, 2: nil} {
		c, err := tlog.NewCosigner(co[i].name, []string{co[i].vkey, co[i+1].vkey})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := n.Cosigned(c, 1000); !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", c.Name(), err, want)
		}
	}
	n.Lines[1].Sig[30] ^= 1
	n.Lines[0].Sig[30] ^= 1 // the log
	if err := open(); !errors.As(err, &invalid) || invalid.Name != origin {
		t.Fatalf("x/mod: %v", err)
	}
	k, _ := tlog.ParseVerifierKey(logKey.vkey)
	if _, err := n.CheckLog(k); !errors.Is(err, tlog.ErrMalformed) {
		t.Errorf("CheckLog: %v", err)
	}
}

// TestLogKeyName: an expected difference (LK-1). tlog-checkpoint only recommends that the log key is named like the
// origin (sum.golang.org signs "go.sum database tree"); Symbolon requires it.
func TestLogKeyName(t *testing.T) {
	k := newKey(t, "log.example", crypto.NoteEd25519, 1)
	c := checkpoint(5)
	s, err := note.NewSigner(k.skey())
	if err != nil {
		t.Fatal(err)
	}
	b, err := note.Sign(&note.Note{Text: string(c.Text())}, s)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := note.Open(b, note.VerifierList(verifiers(t, k)["x/mod"])); err != nil {
		t.Errorf("x/mod: %v", err)
	}
	n, _, ok := compareNote(t, b)
	if !ok {
		t.Fatal("the note itself is fine")
	}
	if _, ok := verify(t, n, k.vkey, k.typ); ok {
		t.Error("Symbolon accepts a log key of another name")
	}
}
