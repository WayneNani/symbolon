package notediff

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"

	fnote "github.com/transparency-dev/formats/note"
	"golang.org/x/mod/sumdb/note"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/tlog"
)

const (
	origin = "vault.example.org/symbolon-tlog/1"
	w1     = "witness.example/w1"
	w2     = "witness.example/w2"
)

// key is one key pair in the forms of all sides, from one seed.
type key struct {
	name   string
	typ    crypto.NoteKeyType
	seed   []byte
	signer *crypto.NoteSigner
	vkey   string // Symbolon's text form
}

func newKey(t testing.TB, name string, typ crypto.NoteKeyType, seed byte) key {
	t.Helper()
	k := key{name: name, typ: typ, seed: bytes.Repeat([]byte{seed}, crypto.NoteSeedSize)}
	var err error
	if k.signer, err = crypto.NewNoteSigner(name, typ, k.seed); err != nil {
		t.Fatal(err)
	}
	k.vkey = tlog.NewVerifierKey(k.signer.Key()).String()
	return k
}

// skey returns the key in the libraries' signer form "PRIVATE+KEY+<name>+<key ID>+base64(type ‖ seed)".
func (k key) skey() string {
	id := strings.SplitN(k.vkey, "+", 3)[1]
	return "PRIVATE+KEY+" + k.name + "+" + id + "+" + base64.StdEncoding.EncodeToString(append([]byte{byte(k.typ)}, k.seed...))
}

// keys are the log key and two co-signers with both keys each.
func keys(t testing.TB) (log key, cosigners []key) {
	return newKey(t, origin, crypto.NoteEd25519, 1), []key{
		newKey(t, w1, crypto.NoteCosignEd25519, 2), newKey(t, w1, crypto.NoteCosignMLDSA44, 3),
		newKey(t, w2, crypto.NoteCosignEd25519, 4), newKey(t, w2, crypto.NoteCosignMLDSA44, 5),
	}
}

// references returns the libraries' verifiers of a verifier key by library: x/mod knows the types 0x01 and 0x06,
// formats 0x04 and 0x06 (it reads a 0x01 key as a co-signature key, TestFormatsLogKey).
func references(vkey string, typ crypto.NoteKeyType) map[string]func() (note.Verifier, error) {
	xmod := func() (note.Verifier, error) { return note.NewVerifier(vkey) }
	formats := func() (note.Verifier, error) { return fnote.NewVerifierForCosignatureV1(vkey) }
	switch typ {
	case crypto.NoteEd25519:
		return map[string]func() (note.Verifier, error){"x/mod": xmod}
	case crypto.NoteCosignEd25519:
		return map[string]func() (note.Verifier, error){"formats": formats}
	default:
		return map[string]func() (note.Verifier, error){"x/mod": xmod, "formats": formats}
	}
}

func verifiers(t testing.TB, k key) map[string]note.Verifier {
	t.Helper()
	out := map[string]note.Verifier{}
	for lib, f := range references(k.vkey, k.typ) {
		v, err := f()
		if err != nil {
			t.Fatalf("%s refuses the %s key of type %d: %v", lib, k.name, k.typ, err)
		}
		out[lib] = v
	}
	return out
}

// farFuture is a clock at which no valid time lies ahead (TL-15 is not compared here).
const farFuture = 1 << 63

// verify is Symbolon's verdict on one key's line in a parsed note, through the exported functions: for the log key
// CheckLog, for a co-signature key a co-signer with this key alone.
func verify(t testing.TB, n tlog.Note, vkey string, typ crypto.NoteKeyType) (time uint64, ok bool) {
	t.Helper()
	if typ == crypto.NoteEd25519 {
		k, err := tlog.ParseVerifierKey(vkey)
		if err != nil {
			t.Fatal(err)
		}
		signed, err := n.CheckLog(k)
		return 0, signed && err == nil
	}
	name, _, _ := strings.Cut(vkey, "+")
	c, err := tlog.NewCosigner(name, []string{vkey})
	if err != nil {
		t.Fatal(err)
	}
	time, err = n.Cosigned(c, farFuture)
	return time, err == nil
}

func checkpoint(size uint64) tlog.Checkpoint {
	if size == 0 {
		return tlog.Checkpoint{Origin: origin, Root: tlog.EmptyRoot()}
	}
	return tlog.Checkpoint{Origin: origin, Size: size, Root: crypto.Hash(binary.BigEndian.AppendUint64(nil, size))}
}

// signed returns c with the lines of the keys at time (0 for the log key).
func signed(t testing.TB, c tlog.Checkpoint, time uint64, ks ...key) tlog.Note {
	t.Helper()
	n := tlog.Note{Checkpoint: c}
	for _, k := range ks {
		at := time
		if k.typ == crypto.NoteEd25519 {
			at = 0
		}
		l, err := tlog.Sign(k.signer, c, at)
		if err != nil {
			t.Fatal(err)
		}
		n.Lines = append(n.Lines, l)
	}
	return n
}

// line formats a signature line from its parts.
func line(name string, id tlog.KeyID, sig []byte) string {
	return fmt.Sprintf("— %s %s\n", name, base64.StdEncoding.EncodeToString(append(id[:], sig...)))
}
