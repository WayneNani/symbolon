package crypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
)

const (
	noteOrigin  = "vault.example.org/symbolon-tlog/1"
	noteWitness = "witness.example/w1"
)

var noteTypes = []NoteKeyType{NoteEd25519, NoteCosignEd25519, NoteCosignMLDSA44}

func noteSeed(b byte) Secret { return bytes.Repeat([]byte{b}, NoteSeedSize) }

// noteSigner returns a signer of a type (for the log type named like the origin) and its bare private keys.
func noteSigner(t testing.TB, typ NoteKeyType) *NoteSigner {
	t.Helper()
	name := noteWitness
	if typ == NoteEd25519 {
		name = noteOrigin
	}
	s, err := NewNoteSigner(name, typ, noteSeed(byte(typ)))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func noteCheckpoint() Checkpoint {
	return Checkpoint{Origin: noteOrigin, Size: 20852, Root: Hash([]byte("root"))}
}

func TestCheckpointText(t *testing.T) {
	c := Checkpoint{Origin: noteOrigin, Size: 0, Root: Hash()}
	want := noteOrigin + "\n0\n47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\n"
	if got := string(c.Text()); got != want {
		t.Fatalf("%q", got)
	}
	c.Size = math.MaxInt64
	if got := string(c.Text()); !strings.Contains(got, "\n9223372036854775807\n") {
		t.Fatalf("%q", got)
	}
}

func TestCheckpointCheck(t *testing.T) {
	for name, tc := range map[string]struct {
		c  Checkpoint
		ok bool
	}{
		"valid":          {noteCheckpoint(), true},
		"empty tree":     {Checkpoint{noteOrigin, 0, Hash()}, true},
		"empty, root":    {Checkpoint{noteOrigin, 0, Hash([]byte("x"))}, false},
		"one, emptyroot": {Checkpoint{noteOrigin, 1, Hash()}, true},
		"max size":       {Checkpoint{noteOrigin, 1<<63 - 1, Hash()}, true},
		"size 2^63":      {Checkpoint{noteOrigin, 1 << 63, Hash()}, false},
		"both":           {Checkpoint{"", 1 << 63, Hash()}, false},
		"no origin":      {Checkpoint{"", 1, Hash()}, false},
		"injected line":  {Checkpoint{noteOrigin + "\n5", 1, Hash()}, false},
	} {
		if err := tc.c.Check(); (err == nil) != tc.ok || (!tc.ok && !errors.Is(err, ErrMalformed)) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestValidNoteName(t *testing.T) {
	for _, n := range []string{"a", noteOrigin, "[2001:db8::1]:8443/symbolon-tlog/2", "zeuge.example/ü", "\x7f", "a!#*b",
		strings.Repeat("n", MaxNoteName)} {
		if !ValidNoteName(n) {
			t.Errorf("%q refused", n)
		}
	}
	for _, n := range []string{"", "a b", "a+b", "a\nb", "a\x01b", "a\x1fb", "a\u00a0b", "a\u0085b", "a\u2003b", "a\xffb", "a\xff b",
		strings.Repeat("n", MaxNoteName+1)} {
		if ValidNoteName(n) {
			t.Errorf("%q accepted", n)
		}
	}
}

func TestNewNoteKeyRejects(t *testing.T) {
	ed := noteSigner(t, NoteEd25519).Key().Bytes()
	ml := noteSigner(t, NoteCosignMLDSA44).Key().Bytes()
	smallOrder := make([]byte, 32)
	smallOrder[0] = 1 // the identity
	nonCanonical := bytes.Repeat([]byte{0xff}, 32)
	nonCanonical[0], nonCanonical[31] = 0xee, 0x7f // y = 1 encoded as p + 1
	for name, tc := range map[string]struct {
		key  string
		typ  NoteKeyType
		pub  []byte
		want error
	}{
		"name":           {"a b", NoteEd25519, ed, ErrMalformed},
		"type 0":         {"a", 0, ed, ErrPublicKey},
		"type 2 (ECDSA)": {"a", 2, ed, ErrPublicKey},
		"type 5":         {"a", 5, ed, ErrPublicKey},
		"small order 1":  {"a", NoteEd25519, smallOrder, ErrPublicKey},
		"small order 4":  {"a", NoteCosignEd25519, smallOrder, ErrPublicKey},
		"non-canonical":  {"a", NoteCosignEd25519, nonCanonical, ErrPublicKey},
		"ed short":       {"a", NoteCosignEd25519, ed[:31], ErrPublicKey},
		"ed as ml":       {"a", NoteCosignMLDSA44, ed, ErrPublicKey},
		"ml as ed":       {"a", NoteCosignEd25519, ml, ErrPublicKey},
		"ml short":       {"a", NoteCosignMLDSA44, ml[:len(ml)-1], ErrPublicKey},
		"ml long":        {"a", NoteCosignMLDSA44, append(bytes.Clone(ml), 0), ErrPublicKey},
	} {
		if k, err := NewNoteKey(tc.key, tc.typ, tc.pub); !errors.Is(err, tc.want) || k != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestNewNoteSignerRejects(t *testing.T) {
	for _, n := range []int{0, NoteSeedSize - 1, NoteSeedSize + 1} {
		for _, typ := range noteTypes {
			if s, err := NewNoteSigner("a", typ, make(Secret, n)); !errors.Is(err, ErrKeySize) || s != nil {
				t.Errorf("seed of %d bytes, type %d: %v", n, typ, err)
			}
		}
	}
	if s, err := NewNoteSigner("a b", NoteEd25519, noteSeed(1)); !errors.Is(err, ErrMalformed) || s != nil {
		t.Errorf("name: %v", err)
	}
	if s, err := NewNoteSigner("a", 5, noteSeed(1)); !errors.Is(err, ErrPublicKey) || s != nil {
		t.Errorf("type: %v", err)
	}
}

func TestNoteKeyAccessors(t *testing.T) {
	for _, typ := range noteTypes {
		k := noteSigner(t, typ).Key()
		pub := k.Bytes()
		again, err := NewNoteKey(k.Name(), k.Type(), pub)
		if err != nil || again.Type() != typ || !bytes.Equal(again.Bytes(), pub) {
			t.Fatalf("type %d: %v", typ, err)
		}
		pub[0] ^= 1 // a copy, and the key keeps its own
		if bytes.Equal(again.Bytes(), pub) || bytes.Equal(k.Bytes(), pub) {
			t.Fatalf("type %d: Bytes is no copy", typ)
		}
	}
}

// The seed is the Ed25519 seed and the ML-DSA ξ itself.
func TestNoteSignerSeed(t *testing.T) {
	seed := noteSeed(9)
	ed := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	ml := must(mldsa.NewPrivateKey(mldsa.MLDSA44(), seed)).PublicKey().Bytes()
	for typ, want := range map[NoteKeyType][]byte{NoteEd25519: ed, NoteCosignEd25519: ed, NoteCosignMLDSA44: ml} {
		s, err := NewNoteSigner("a", typ, seed)
		if err != nil || !bytes.Equal(s.Key().Bytes(), want) {
			t.Errorf("type %d: %v", typ, err)
		}
	}
	if len(ml) != NoteMLDSAPublicKeySize {
		t.Error("NoteMLDSAPublicKeySize")
	}
}

// TestNoteSignedBytes checks the signed bytes against the C2SP formats written out by hand: signed-note's text for the
// log key; tlog-cosignature's example lines for Ed25519; CosignedSubtree with the empty context for ML-DSA-44.
func TestNoteSignedBytes(t *testing.T) {
	c := noteCheckpoint()
	const time = 1679315147
	text := noteOrigin + "\n20852\nSBNJTRN+FjG7owHVrKtue7eqdM4RhdRWVl71HXN2d7I=\n"
	if string(c.Text()) != text {
		t.Fatalf("text %q", c.Text())
	}
	root := Hash([]byte("root"))
	subtree := "737562747265652f76310a00" + // "subtree/v1\n\0"
		"12" + hex.EncodeToString([]byte(noteWitness)) + "00000000641850cb" +
		"21" + hex.EncodeToString([]byte(noteOrigin)) + "0000000000000000" + "0000000000005174" + hex.EncodeToString(root[:])
	log, err := noteSigner(t, NoteEd25519).Sign(c, 0)
	if err != nil || len(log) != 64 {
		t.Fatal(err)
	}
	if !ed25519.Verify(noteSigner(t, NoteEd25519).Key().Bytes(), []byte(text), log) {
		t.Error("log signature")
	}
	ed, err := noteSigner(t, NoteCosignEd25519).Sign(c, time)
	if err != nil || len(ed) != 72 || binary.BigEndian.Uint64(ed) != time {
		t.Fatal(err)
	}
	if !ed25519.Verify(noteSigner(t, NoteCosignEd25519).Key().Bytes(), []byte("cosignature/v1\ntime 1679315147\n"+text), ed[8:]) {
		t.Error("Ed25519 co-signature")
	}
	ml, err := noteSigner(t, NoteCosignMLDSA44).Sign(c, time)
	if err != nil || len(ml) != 8+2420 || binary.BigEndian.Uint64(ml) != time {
		t.Fatal(err)
	}
	pk := must(mldsa.NewPublicKey(mldsa.MLDSA44(), noteSigner(t, NoteCosignMLDSA44).Key().Bytes()))
	if err := mldsa.Verify(pk, unhex(t, subtree), ml[8:], nil); err != nil {
		t.Error("ML-DSA-44 co-signature")
	}
}

func TestNoteSignVerify(t *testing.T) {
	root := Hash([]byte("root"))
	for _, typ := range noteTypes {
		s := noteSigner(t, typ)
		times := []uint64{0, 1, 1679315147, 1<<63 - 1}
		if typ == NoteEd25519 {
			times = times[:1]
		}
		for _, time := range times {
			for _, c := range []Checkpoint{noteCheckpoint(), {noteOrigin, 0, Hash()}, {noteOrigin, 1<<63 - 1, root}} {
				sig, err := s.Sign(c, time)
				if err != nil {
					t.Fatalf("type %d, time %d: %v", typ, time, err)
				}
				if got, err := s.Key().Verify(c, sig); err != nil || got != time {
					t.Fatalf("type %d, time %d: %d, %v", typ, time, got, err)
				}
			}
		}
	}
}

func TestNoteVerifyRejects(t *testing.T) {
	c := noteCheckpoint()
	for _, typ := range noteTypes {
		s := noteSigner(t, typ)
		time := uint64(1000)
		if typ == NoteEd25519 {
			time = 0
		}
		sig, err := s.Sign(c, time)
		if err != nil {
			t.Fatal(err)
		}
		reject := func(name string, k *NoteKey, c Checkpoint, sig []byte) {
			t.Helper()
			if got, err := k.Verify(c, sig); !errors.Is(err, ErrSignature) || got != 0 {
				t.Errorf("type %d, %s: %d, %v", typ, name, got, err)
			}
		}
		for name, edit := range map[string]func(*Checkpoint){
			"size":         func(c *Checkpoint) { c.Size++ },
			"root":         func(c *Checkpoint) { c.Root[31] ^= 1 },
			"origin":       func(c *Checkpoint) { c.Origin = "vault.example.org/symbolon-tlog/2" },
			"empty origin": func(c *Checkpoint) { c.Origin = "" },
			"size 2^63":    func(c *Checkpoint) { c.Size = 1 << 63 },
		} {
			e := c
			edit(&e)
			reject(name, s.Key(), e, sig)
		}
		for name, b := range map[string][]byte{
			"nothing": nil, "7 bytes": sig[:7], "8 bytes": sig[:8], "short": sig[:len(sig)-1],
			"long": append(bytes.Clone(sig), 0), "first byte": flip(sig, 0), "time": flip(sig, 7), "last byte": flip(sig, -1),
			"byte 20": flip(sig, 20),
		} {
			reject(name, s.Key(), c, b)
		}
		other := must(NewNoteSigner(s.Key().Name(), typ, noteSeed(200)))
		reject("other key", other.Key(), c, sig)
		for _, o := range noteTypes {
			if o != typ {
				reject(fmt.Sprintf("as type %d", o), noteSigner(t, o).Key(), c, sig)
			}
		}
	}
}

// The same key and name under another type: the signed bytes keep the two Ed25519 types apart, not only the key.
func TestNoteTypesSeparated(t *testing.T) {
	c := noteCheckpoint()
	log := must(NewNoteSigner(noteOrigin, NoteEd25519, noteSeed(1)))
	co := must(NewNoteSigner(noteOrigin, NoteCosignEd25519, noteSeed(1)))
	l, cs := must(log.Sign(c, 0)), must(co.Sign(c, 5))
	if _, err := log.Key().Verify(c, cs[8:]); !errors.Is(err, ErrSignature) {
		t.Error("a co-signature verifies as a log signature")
	}
	if _, err := co.Key().Verify(c, append(make([]byte, 8), l...)); !errors.Is(err, ErrSignature) {
		t.Error("a log signature verifies as a co-signature")
	}
}

// Ed25519 co-signatures do not cover the co-signer's name, ML-DSA-44 ones do (CO-1).
func TestNoteCosignerName(t *testing.T) {
	c := noteCheckpoint()
	for typ, want := range map[NoteKeyType]bool{NoteCosignEd25519: true, NoteCosignMLDSA44: false} {
		sig := must(noteSigner(t, typ).Sign(c, 5))
		other := must(NewNoteKey("witness.example/w2", typ, noteSigner(t, typ).Key().Bytes()))
		if _, err := other.Verify(c, sig); (err == nil) != want {
			t.Errorf("type %d: %v", typ, err)
		}
	}
}

// TestNoteVerifyStrict signs what Sign refuses with the bare private keys: a valid signature does not help a time of
// 2^63, a checkpoint that is none, a log key of another origin (LK-1), a context other than the empty one (CO-3) or an
// Ed25519 signature with S + L (SG-2).
func TestNoteVerifyStrict(t *testing.T) {
	c := noteCheckpoint()
	raw := func(s *NoteSigner, c Checkpoint, time uint64) []byte {
		b := binary.BigEndian.AppendUint64(nil, time)
		if s.Key().Type() == NoteCosignEd25519 {
			m := append(fmt.Appendf(nil, "cosignature/v1\ntime %d\n", time), c.Text()...)
			return append(b, ed25519.Sign(s.ed, m)...)
		}
		m := append([]byte("subtree/v1\n\x00"), byte(len(noteWitness)))
		m = binary.BigEndian.AppendUint64(append(m, noteWitness...), time)
		m = append(append(m, byte(len(c.Origin))), c.Origin...)
		m = binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(m, 0), c.Size)
		return append(b, must(s.ml.Sign(nil, append(m, c.Root[:]...), nil))...)
	}
	for _, typ := range noteTypes[1:] {
		s := noteSigner(t, typ)
		if got, err := s.Key().Verify(c, raw(s, c, 1<<63-1)); err != nil || got != 1<<63-1 {
			t.Fatalf("type %d: the test's own signature: %v", typ, err)
		}
		if _, err := s.Key().Verify(c, raw(s, c, 1<<63)); !errors.Is(err, ErrSignature) {
			t.Errorf("type %d: time 2^63: %v", typ, err)
		}
		for name, bad := range map[string]Checkpoint{
			"size 2^63": {noteOrigin, 1 << 63, c.Root}, "empty tree with a root": {noteOrigin, 0, c.Root},
			"origin with a line": {"a\nb", 1, c.Root},
		} {
			if _, err := s.Key().Verify(bad, raw(s, bad, 1)); !errors.Is(err, ErrSignature) {
				t.Errorf("type %d, %s: %v", typ, name, err)
			}
		}
	}
	log := noteSigner(t, NoteEd25519)
	for _, origin := range []string{"vault.example.org/symbolon-tlog/2", "a"} {
		foreign := c
		foreign.Origin = origin
		// Also with a signature of the empty message: a checkpoint without signed bytes is never verified.
		for _, m := range [][]byte{foreign.Text(), nil} {
			if _, err := log.Key().Verify(foreign, ed25519.Sign(log.ed, m)); !errors.Is(err, ErrSignature) {
				t.Errorf("log key of another origin: %v", err)
			}
		}
	}
	ml := noteSigner(t, NoteCosignMLDSA44)
	m := must(ml.Key().message(c, 7))
	for ctx, ok := range map[string]bool{"": true, "symbolon/v1": false, "\x00": false} {
		sig := append(binary.BigEndian.AppendUint64(nil, 7), must(ml.ml.Sign(nil, m, &mldsa.Options{Context: ctx}))...)
		if _, err := ml.Key().Verify(c, sig); (err == nil) != ok {
			t.Errorf("context %q: %v", ctx, err)
		}
	}
	sig := must(log.Sign(c, 0))
	addL(sig[32:])
	if _, err := log.Key().Verify(c, sig); !errors.Is(err, ErrSignature) {
		t.Errorf("S + L: %v", err)
	}
}

// addL adds the group order L to a little-endian scalar in place.
func addL(s []byte) {
	l, _ := hex.DecodeString("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
	carry := 0
	for i := range s {
		carry += int(s[i]) + int(l[i])
		s[i] = byte(carry)
		carry >>= 8
	}
}

func TestNoteSignRejects(t *testing.T) {
	c := noteCheckpoint()
	for _, typ := range noteTypes {
		s := noteSigner(t, typ)
		for name, bad := range map[string]Checkpoint{
			"size 2^63": {noteOrigin, 1 << 63, c.Root}, "empty tree with a root": {noteOrigin, 0, c.Root},
			"extra line": {noteOrigin + "\n1", 1, c.Root}, "zero": {},
		} {
			if sig, err := s.Sign(bad, 0); !errors.Is(err, ErrMalformed) || sig != nil {
				t.Errorf("type %d, %s: %v", typ, name, err)
			}
		}
		if sig, err := s.Sign(c, 1<<63); !errors.Is(err, ErrMalformed) || sig != nil {
			t.Errorf("type %d, time 2^63: %v", typ, err)
		}
	}
	log := noteSigner(t, NoteEd25519)
	if _, err := log.Sign(c, 1); !errors.Is(err, ErrMalformed) {
		t.Errorf("log signature with a time: %v", err)
	}
	for _, c.Origin = range []string{"vault.example.org/symbolon-tlog/2", "a"} {
		for _, time := range []uint64{0, 1} {
			if _, err := log.Sign(c, time); !errors.Is(err, ErrMalformed) {
				t.Errorf("log key of another origin: %v", err)
			}
		}
	}
}

func TestNoteSignerRedacted(t *testing.T) {
	for _, typ := range noteTypes {
		s := noteSigner(t, typ)
		for _, f := range []string{"%v", "%+v", "%#v", "%s", "%x"} {
			if got := fmt.Sprintf(f, *s) + fmt.Sprintf(f, s); got != Redacted+Redacted {
				t.Errorf("%s prints %q", f, got)
			}
		}
		if s.String() != Redacted || s.GoString() != Redacted {
			t.Error("String or GoString")
		}
	}
}

// FuzzNoteVerify: no input panics, and only the checkpoint the seeds were signed over verifies.
func FuzzNoteVerify(f *testing.F) {
	c := noteCheckpoint()
	keys := make([]*NoteKey, len(noteTypes))
	for i, typ := range noteTypes {
		s := noteSigner(f, typ)
		keys[i] = s.Key()
		f.Add(uint8(i), c.Origin, c.Size, c.Root[:], must(s.Sign(c, uint64(min(i, 1)))))
	}
	f.Fuzz(func(t *testing.T, i uint8, origin string, size uint64, root, sig []byte) {
		k := keys[int(i)%len(keys)]
		in := Checkpoint{Origin: origin, Size: size}
		copy(in.Root[:], root)
		if _, err := k.Verify(in, sig); err == nil && in != c {
			t.Fatalf("type %d accepted a forgery", k.Type())
		}
	})
}
