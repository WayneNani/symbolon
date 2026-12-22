package notediff

import (
	"encoding/json"
	"flag"
	"os"
	"testing"

	fnote "github.com/transparency-dev/formats/note"
	"golang.org/x/mod/sumdb/note"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/tlog"
)

const vectorFile = "../../spec/test-vectors/external/c2sp/reference_signers.json"

var write = flag.Bool("write", false, "sign spec/test-vectors/external/c2sp/reference_signers.json anew")

type vector struct {
	TcID    int    `json:"tcId"`
	Comment string `json:"comment"`
	Origin  string `json:"origin"`
	VKey    string `json:"vkey"`
	Note    string `json:"note"`
	Result  string `json:"result"`
	Time    uint64 `json:"time"`
}

type vectors struct {
	Source string   `json:"source"`
	Subset string   `json:"subset"`
	Tests  []vector `json:"tests"`
}

// TestVectors checks the notes the libraries signed for core/tlog's tests, which have no libraries: both sides accept
// them with the same time. With -write it signs them anew.
func TestVectors(t *testing.T) {
	if *write {
		writeVectors(t)
	}
	raw, err := os.ReadFile(vectorFile)
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Tests) != 5 {
		t.Fatalf("%d cases", len(v.Tests))
	}
	logKey, co := keys(t)
	for i, k := range []key{logKey, co[0], co[1], co[1], co[1]} {
		tc := v.Tests[i]
		n, _, ok := compareNote(t, []byte(tc.Note))
		if !ok || tc.VKey != k.vkey {
			t.Fatalf("%d: refused, or another key", tc.TcID)
		}
		if time, ok := verify(t, n, k.vkey, k.typ); !ok || time != tc.Time {
			t.Errorf("%d: %v, time %d", tc.TcID, ok, time)
		}
		compareVerify(t, n, []key{k})
	}
}

func writeVectors(t *testing.T) {
	t.Helper()
	logKey, co := keys(t)
	v := vectors{
		Source: "golang.org/x/mod v0.44.0 sumdb/note and github.com/transparency-dev/formats v0.1.1 note, run by tools/notediff",
		Subset: "one checkpoint signed by each library with each key type it can sign; the test keys are made of repeated bytes",
	}
	add := func(comment string, c tlog.Checkpoint, k key, s note.Signer) {
		b, err := note.Sign(&note.Note{Text: string(c.Text())}, s)
		if err != nil {
			t.Fatal(err)
		}
		n, err := tlog.ParseNote(b, origin)
		if err != nil {
			t.Fatal(err)
		}
		time, _ := verify(t, n, k.vkey, k.typ)
		v.Tests = append(v.Tests, vector{len(v.Tests) + 1, comment, origin, k.vkey, string(b), "valid", time})
	}
	signer := func(s note.Signer, err error) note.Signer {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	c := checkpoint(20852)
	add("x/mod, log key 0x01", c, logKey, signer(note.NewSigner(logKey.skey())))
	add("formats, co-signature key 0x04", c, co[0], signer(fnote.NewSignerForCosignatureV1(co[0].skey())))
	add("formats, co-signature key 0x06", c, co[1], signer(fnote.NewSignerForCosignatureV1(co[1].skey())))
	add("x/mod, co-signature key 0x06", c, co[1], signer(note.NewSigner(co[1].skey())))
	s, err := fnote.NewMLDSASigner(co[1].skey())
	if err != nil {
		t.Fatal(err)
	}
	add("formats, co-signature key 0x06, empty tree, largest time", checkpoint(0), co[1], subtreeSigner{s, 1<<63 - 1})
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vectorFile, append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

// subtreeSigner signs a checkpoint as formats' subtree [0, size) at a given time.
type subtreeSigner struct {
	*fnote.SubtreeSigner
	time uint64
}

func (s subtreeSigner) Sign(msg []byte) ([]byte, error) {
	c, err := parseText(msg)
	if err != nil {
		return nil, err
	}
	return s.SignSubtree(s.time, c.Origin, 0, c.Size, c.Root[:])
}

// parseText reads a checkpoint's text through a note with a placeholder line.
func parseText(msg []byte) (crypto.Checkpoint, error) {
	n, err := tlog.ParseNote(append(append(msg[:len(msg):len(msg)], '\n'), sigLine("w", 1, 1)...), origin)
	return n.Checkpoint, err
}
