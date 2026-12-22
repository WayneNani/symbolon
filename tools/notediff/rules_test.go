package notediff

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"filippo.io/edwards25519"
	"github.com/transparency-dev/formats/log"
	"golang.org/x/mod/sumdb/note"

	"github.com/WayneNani/symbolon/core/tlog"
)

// The expected differences: the rules of spec/20 CP-1…CP-3 and CO-1 that are stricter than the libraries. Each is
// recognised here from the bytes, without Symbolon's code. A note or key that the libraries accept and that breaks none of
// them must be accepted by Symbolon, and one that breaks any must be refused.
const (
	ruleSize      = "CP-3: more than 64 KiB"
	ruleLines     = "CP-3: more than 24 signature lines"
	ruleBase64    = "CP-3: base64 that is not canonical"
	ruleDuplicate = "CP-3: two lines with the same name and key ID"
	ruleExtension = "CP-2: an extension line"
	ruleOrigin    = "CP-1, CP-3: not the expected origin"
	ruleDecimal   = "CP-3: a size with leading zeros"
	ruleMaxSize   = "CP-3: a size of 2^63 or more"
	ruleRoot      = "CP-3: a root that has not 32 bytes"
	ruleEmpty     = "CP-3: an empty tree with another root"
	ruleName      = "CP-3: a key name of more than 255 bytes (tlog-cosignature)"
	ruleHex       = "CO-1: a key ID that is not in lowercase hex"
	ruleKeyID     = "CO-1: a key ID of another key (formats ignores it)"
	rulePoint     = "CO-3 (BV-2): an Ed25519 key that is no canonical point or of small order"
)

var decimal = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)

func canonical(b64 string) bool {
	_, err := base64.StdEncoding.Strict().DecodeString(b64)
	return err == nil && !strings.ContainsAny(b64, "\r\n")
}

// refNote is a note as the libraries read it.
type refNote struct {
	text string
	cp   log.Checkpoint
	ext  []byte
}

// refParse parses a note with x/mod (Open without keys) and its text with formats.
func refParse(b []byte) (refNote, error) {
	_, err := note.Open(b, nil)
	var un *note.UnverifiedNoteError
	if !errors.As(err, &un) {
		return refNote{}, fmt.Errorf("x/mod: %w", err)
	}
	r := refNote{text: un.Note.Text}
	r.ext, err = r.cp.Unmarshal([]byte(r.text))
	if err != nil {
		return refNote{}, fmt.Errorf("formats: %w", err)
	}
	return r, nil
}

// noteRules returns the rules a note breaks that the libraries accepted as r.
func noteRules(b []byte, r refNote) []string {
	var out []string
	add := func(broken bool, rule string) {
		if broken {
			out = append(out, rule)
		}
	}
	sigs := string(b[bytes.LastIndex(b, []byte("\n\n"))+2:])
	lines := strings.Split(strings.TrimSuffix(sigs, "\n"), "\n")
	add(len(b) > 65536, ruleSize)
	add(len(lines) > 24, ruleLines)
	text := strings.Split(r.text, "\n")
	add(text[0] != origin, ruleOrigin)
	add(!decimal.MatchString(text[1]), ruleDecimal)
	add(r.cp.Size >= 1<<63, ruleMaxSize)
	add(!canonical(text[2]), ruleBase64)
	add(len(r.cp.Hash) != 32, ruleRoot)
	empty := tlog.EmptyRoot()
	add(r.cp.Size == 0 && !bytes.Equal(r.cp.Hash, empty[:]), ruleEmpty)
	add(len(r.ext) > 0, ruleExtension)
	seen := map[string]bool{}
	for _, l := range lines {
		f := strings.Split(l, " ")
		add(len(f[1]) > 255, ruleName)
		add(!canonical(f[2]), ruleBase64)
		raw, _ := base64.StdEncoding.DecodeString(f[2])
		id := f[1] + string(raw[:4])
		add(seen[id], ruleDuplicate)
		seen[id] = true
	}
	return out
}

// compareNote parses a note with both sides and compares the verdicts: Symbolon accepts exactly what the libraries
// accept without breaking a rule, with the same origin, size, root and lines. It returns the broken rules.
func compareNote(t testing.TB, b []byte) (tlog.Note, []string, bool) {
	t.Helper()
	n, err := tlog.ParseNote(b, origin)
	r, rerr := refParse(b)
	if rerr != nil {
		if err == nil {
			t.Fatalf("Symbolon accepts what the libraries refuse (%v): %q", rerr, b)
		}
		return n, nil, false
	}
	rules := noteRules(b, r)
	if (err == nil) != (len(rules) == 0) {
		t.Fatalf("Symbolon: %v; the libraries accept; broken rules %q: %q", err, rules, b)
	}
	if err != nil {
		return n, rules, false
	}
	if r.cp.Origin != n.Origin || r.cp.Size != n.Size || !bytes.Equal(r.cp.Hash, n.Root[:]) || r.text != string(n.Text()) {
		t.Fatalf("different checkpoints: %+v, %+v", r.cp, n.Checkpoint)
	}
	if !bytes.Equal(r.cp.Marshal(), n.Text()) || !bytes.Equal(n.Encode(), b) {
		t.Fatalf("different encodings of %q", b)
	}
	_, err = note.Open(b, nil)
	var un *note.UnverifiedNoteError
	if !errors.As(err, &un) || len(un.Note.UnverifiedSigs) != len(n.Lines) {
		t.Fatalf("different lines of %q", b)
	}
	for i, s := range un.Note.UnverifiedSigs {
		l := n.Lines[i]
		if s.Name != l.Name || s.Hash != binary.BigEndian.Uint32(l.KeyID[:]) || line(s.Name, l.KeyID, l.Sig) != "— "+s.Name+" "+s.Base64+"\n" {
			t.Fatalf("line %d differs: %+v, %+v", i, s, l)
		}
	}
	return n, nil, true
}

// keyRules returns the rules a verifier key breaks that a library accepted.
func keyRules(vkey string, v note.Verifier) []string {
	var out []string
	f := strings.SplitN(vkey, "+", 3)
	raw, _ := base64.StdEncoding.DecodeString(f[2])
	if len(f[0]) > 255 {
		out = append(out, ruleName)
	}
	if strings.ToLower(f[1]) != f[1] {
		out = append(out, ruleHex)
	}
	if strings.ToLower(f[1]) != fmt.Sprintf("%08x", v.KeyHash()) {
		out = append(out, ruleKeyID)
	}
	if !canonical(f[2]) {
		out = append(out, ruleBase64)
	}
	if raw[0] != 6 && !goodPoint(raw[1:]) {
		out = append(out, rulePoint)
	}
	return out
}

func goodPoint(pub []byte) bool {
	p, err := new(edwards25519.Point).SetBytes(pub)
	return err == nil && bytes.Equal(p.Bytes(), pub) &&
		new(edwards25519.Point).MultByCofactor(p).Equal(edwards25519.NewIdentityPoint()) == 0
}
