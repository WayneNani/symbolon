package tlog

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
)

const testOrigin = "vault.example.org/symbolon-tlog/1"

func signerOf(t testing.TB, name string, typ crypto.NoteKeyType, seed byte) *crypto.NoteSigner {
	t.Helper()
	s, err := crypto.NewNoteSigner(name, typ, bytes.Repeat([]byte{seed}, crypto.NoteSeedSize))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func logSigner(t testing.TB) *crypto.NoteSigner {
	return signerOf(t, testOrigin, crypto.NoteEd25519, 1)
}

func signLine(t testing.TB, s *crypto.NoteSigner, c Checkpoint, time uint64) Line {
	t.Helper()
	l, err := Sign(s, c, time)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func testCheckpoint() Checkpoint {
	return Checkpoint{Origin: testOrigin, Size: 20852, Root: crypto.Hash([]byte("root"))}
}

// testNote is a checkpoint with the log's line and one co-signer's two lines.
func testNote(t testing.TB) Note {
	t.Helper()
	c := testCheckpoint()
	return Note{Checkpoint: c, Lines: []Line{
		signLine(t, logSigner(t), c, 0),
		signLine(t, signerOf(t, "witness.example/w1", crypto.NoteCosignEd25519, 2), c, 1000),
		signLine(t, signerOf(t, "witness.example/w1", crypto.NoteCosignMLDSA44, 3), c, 1010),
	}}
}

func TestOrigin(t *testing.T) {
	host253 := strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("b", 61)
	long := strings.Repeat("a", 255-len("/symbolon-tlog/1"))
	for _, tc := range []struct {
		server string
		n      uint64
		want   string
	}{
		{"https://vault.example.org", 1, "vault.example.org/symbolon-tlog/1"},
		{"https://vault.example.org/", 2, "vault.example.org/symbolon-tlog/2"},
		{"HTTPS://Vault.EXAMPLE.org", 1, "vault.example.org/symbolon-tlog/1"},
		{"https://vault.example.org:443", 1, "vault.example.org/symbolon-tlog/1"},
		{"https://vault.example.org:0443/", 1, "vault.example.org/symbolon-tlog/1"},
		{"https://vault.example.org:8443", 1, "vault.example.org:8443/symbolon-tlog/1"},
		{"https://vault.example.org:80", 1, "vault.example.org:80/symbolon-tlog/1"},
		{"https://vault.example.org:65535", 1, "vault.example.org:65535/symbolon-tlog/1"},
		{"http://localhost:80", 1, "localhost/symbolon-tlog/1"},
		{"http://127.0.0.1:443", 1, "127.0.0.1:443/symbolon-tlog/1"},
		{"https://xn--bcher-kva.example", 1, "xn--bcher-kva.example/symbolon-tlog/1"},
		{"https://[2001:DB8:0::1]", 1, "[2001:db8::1]/symbolon-tlog/1"},
		{"https://[::1]:8443", math.MaxUint64, "[::1]:8443/symbolon-tlog/18446744073709551615"},
		{"https://a", 1, "a/symbolon-tlog/1"},
		{"https://" + host253, 1, ""}, // 253 + 16 bytes
		{"https://" + long, 1, long + "/symbolon-tlog/1"},
		{"https://" + long + "a", 1, ""},
		{"https://vault.example.org", 0, ""},
		{"https://[::1", 0, ""}, {"https://user@vault.example.org:", 1, ""},
		{"", 1, ""}, {"vault.example.org", 1, ""}, {"ftp://vault.example.org", 1, ""}, {"https:vault.example.org", 1, ""},
		{"https://", 1, ""}, {"https:///x", 1, ""}, {"https://vault.example.org//", 1, ""},
		{"https://vault.example.org/x", 1, ""}, {"https://vault.example.org?", 1, ""},
		{"https://vault.example.org/?q", 1, ""}, {"https://vault.example.org#", 1, ""},
		{"https://vault.example.org#f", 1, ""}, {"https://user@vault.example.org", 1, ""},
		{"https://vault.example.org:", 1, ""}, {"https://vault.example.org:0", 1, ""},
		{"https://vault.example.org:65536", 1, ""}, {"https://vault.example.org:x", 1, ""},
		{"https://vault.example.org.", 1, ""}, {"https://.example.org", 1, ""}, {"https://a..b", 1, ""},
		{"https://-a.example", 1, ""}, {"https://a-.example", 1, ""}, {"https://a_b.example", 1, ""},
		{"https://bücher.example", 1, ""}, {"https://b%C3%BCcher.example", 1, ""},
		{"https://\u212aey.example", 1, ""}, // the Kelvin sign, which lowercases to k
		{"https://[fe80::1%25eth0]", 1, ""}, {"https://[::1", 1, ""}, {"https://::1", 1, ""},
		{"https://vault.example.org\n", 1, ""},
	} {
		got, err := Origin(tc.server, tc.n)
		if got != tc.want || (err == nil) != (tc.want != "") || (err != nil && !errors.Is(err, ErrMalformed)) {
			t.Errorf("Origin(%q, %d) = %q, %v, want %q", tc.server, tc.n, got, err, tc.want)
		}
	}
}

func TestVerifierKey(t *testing.T) {
	longest := strings.Repeat("n", crypto.MaxNoteName)
	for _, s := range []*crypto.NoteSigner{
		logSigner(t), signerOf(t, "w", crypto.NoteCosignEd25519, 2), signerOf(t, "w", crypto.NoteCosignMLDSA44, 3),
		signerOf(t, longest, crypto.NoteCosignMLDSA44, 3),
	} {
		k := NewVerifierKey(s.Key())
		p, err := ParseVerifierKey(k.String())
		if err != nil || p.String() != k.String() || p.id != k.id || !bytes.Equal(p.key.Bytes(), s.Key().Bytes()) {
			t.Fatalf("%s: %v", k, err)
		}
	}
	if n := len(NewVerifierKey(signerOf(t, longest, crypto.NoteCosignMLDSA44, 3).Key()).String()); n != MaxVerifierKey {
		t.Fatalf("longest key %d, MaxVerifierKey %d", n, MaxVerifierKey)
	}
}

func TestParseVerifierKeyRejects(t *testing.T) {
	good := NewVerifierKey(signerOf(t, "witness.example/w1", crypto.NoteCosignEd25519, 2).Key()).String()
	f := strings.SplitN(good, "+", 3)
	raw, _ := base64.StdEncoding.DecodeString(f[2])
	upper := strings.ToUpper(f[1])
	if upper == f[1] {
		t.Fatal("the key ID has no letter")
	}
	badID := "00000000"
	ml := NewVerifierKey(signerOf(t, "w", crypto.NoteCosignMLDSA44, 3).Key())
	ecdsa := append([]byte{2}, raw[1:]...)
	for name, s := range map[string]string{
		"empty":                "",
		"name only":            f[0],
		"no key":               f[0] + "+" + f[1],
		"empty key":            f[0] + "+" + f[1] + "+",
		"empty name":           "+" + f[1] + "+" + f[2],
		"name with a space":    "a b+" + f[1] + "+" + f[2],
		"other name":           "witness.example/w2+" + f[1] + "+" + f[2],
		"other key ID":         f[0] + "+" + badID + "+" + f[2],
		"uppercase key ID":     f[0] + "+" + upper + "+" + f[2],
		"short key ID":         f[0] + "+" + f[1][:7] + "+" + f[2],
		"type byte only":       f[0] + "+" + f[1] + "+" + base64.StdEncoding.EncodeToString(raw[:1]),
		"unknown type":         f[0] + "+" + f[1] + "+" + base64.StdEncoding.EncodeToString(ecdsa),
		"no base64":            f[0] + "+" + f[1] + "+!" + f[2],
		"base64 with newline":  f[0] + "+" + f[1] + "+" + f[2][:4] + "\n" + f[2][4:],
		"trailing newline":     good + "\n",
		"trailing part":        good + "+",
		"too long":             good + strings.Repeat("A", MaxVerifierKey),
		"non-canonical base64": unusedBits(t, ml.String()),
	} {
		if k, err := ParseVerifierKey(s); !errors.Is(err, ErrMalformed) || k.key != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// unusedBits changes the unused bits of the last base64 digit of a verifier key; the key bytes stay the same.
func unusedBits(t *testing.T, key string) string {
	t.Helper()
	const digits = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	i := len(strings.TrimRight(key, "=")) - 1
	out := key[:i] + string(digits[strings.IndexByte(digits, key[i])+1]) + key[i+1:]
	want, _ := base64.StdEncoding.DecodeString(strings.SplitN(key, "+", 3)[2])
	got, err := base64.StdEncoding.DecodeString(strings.SplitN(out, "+", 3)[2])
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal("the changed key does not decode to the same bytes")
	}
	return out
}

func TestNoteRoundTrip(t *testing.T) {
	n := testNote(t)
	b := n.Encode()
	p, err := ParseNote(b, testOrigin)
	if err != nil {
		t.Fatal(err)
	}
	if p.Checkpoint != n.Checkpoint || len(p.Lines) != 3 || !bytes.Equal(p.Encode(), b) {
		t.Fatal("round trip")
	}
	for i, l := range p.Lines {
		if l.Name != n.Lines[i].Name || l.KeyID != n.Lines[i].KeyID || !bytes.Equal(l.Sig, n.Lines[i].Sig) {
			t.Fatalf("line %d", i)
		}
	}
	// Encode does not write into the array behind KeyID or Sig.
	if !bytes.Equal(n.Encode(), b) {
		t.Fatal("second encoding differs")
	}
}

// line returns a signature line with n bytes behind the key ID.
func rawLine(name string, id byte, n int) string {
	return "— " + name + " " + base64.StdEncoding.EncodeToString(append([]byte{id, 0, 0, 0}, make([]byte, n)...)) + "\n"
}

func TestParseNoteRules(t *testing.T) {
	const root = "SBNJTRN+FjG7owHVrKtue7eqdM4RhdRWVl71HXN2d7I="
	const empty = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
	line := rawLine("w", 1, 1)
	lines := func(n int) string {
		var b strings.Builder
		for i := range n {
			b.WriteString(rawLine("w", byte(i), 1))
		}
		return b.String()
	}
	head := testOrigin + "\n20852\n" + root + "\n\n"
	// A note of exactly MaxNote bytes: one line whose signature fills it.
	fill := MaxNote - len(head) - len("— w \n")
	pad := "w"
	for fill%4 != 0 {
		pad, fill = pad+"w", fill-1
	}
	exact := head + rawLine(pad, 1, fill/4*3-4)
	if len(exact) != MaxNote {
		t.Fatalf("test note of %d bytes", len(exact))
	}
	over := head + rawLine(pad+"w", 1, fill/4*3-4)
	for name, tc := range map[string]struct {
		note string
		ok   bool
	}{
		"one line":                      {head + line, true},
		"24 lines":                      {head + lines(24), true},
		"25 lines":                      {head + lines(25), false},
		"26 lines":                      {head + lines(26), false},
		"25 lines, no final newline":    {strings.TrimSuffix(head+lines(25), "\n"), false},
		"64 KiB":                        {exact, true},
		"64 KiB + 1":                    {over, false},
		"empty":                         {"", false},
		"no signatures":                 {head, false},
		"no blank line":                 {strings.TrimSuffix(head, "\n") + line, false},
		"no final newline":              {head + strings.TrimSuffix(line, "\n"), false},
		"blank line at the end":         {head + line + "\n", false},
		"second blank line":             {head + "\n" + line, false},
		"blank between lines":           {head + line + "\n" + rawLine("w", 2, 1), false},
		"extension line":                {testOrigin + "\n20852\n" + root + "\next\n\n" + line, false},
		"two lines of text":             {testOrigin + "\n20852\n\n" + line, false},
		"other origin":                  {"vault.example.org/symbolon-tlog/2\n20852\n" + root + "\n\n" + line, false},
		"origin in upper case":          {"Vault.example.org/symbolon-tlog/1\n20852\n" + root + "\n\n" + line, false},
		"leading empty line":            {"\n" + head + line, false},
		"size 0":                        {testOrigin + "\n0\n" + empty + "\n\n" + line, true},
		"size 0, other root":            {testOrigin + "\n0\n" + root + "\n\n" + line, false},
		"size 1":                        {testOrigin + "\n1\n" + root + "\n\n" + line, true},
		"size 2^63 - 1":                 {testOrigin + "\n9223372036854775807\n" + root + "\n\n" + line, true},
		"size 2^63":                     {testOrigin + "\n9223372036854775808\n" + root + "\n\n" + line, false},
		"size 2^63 with a zero":         {testOrigin + "\n09223372036854775808\n" + root + "\n\n" + line, false},
		"size 2^64":                     {testOrigin + "\n18446744073709551616\n" + root + "\n\n" + line, false},
		"size with a zero":              {testOrigin + "\n020852\n" + root + "\n\n" + line, false},
		"size 00":                       {testOrigin + "\n00\n" + empty + "\n\n" + line, false},
		"size with a sign":              {testOrigin + "\n+20852\n" + root + "\n\n" + line, false},
		"negative size":                 {testOrigin + "\n-1\n" + root + "\n\n" + line, false},
		"hexadecimal size":              {testOrigin + "\n0x1\n" + root + "\n\n" + line, false},
		"empty size":                    {testOrigin + "\n\n" + root + "\n\n" + line, false},
		"size with a space":             {testOrigin + "\n20852 \n" + root + "\n\n" + line, false},
		"root of 31 bytes":              {testOrigin + "\n1\n" + base64.StdEncoding.EncodeToString(make([]byte, 31)) + "\n\n" + line, false},
		"root of 33 bytes":              {testOrigin + "\n1\n" + base64.StdEncoding.EncodeToString(make([]byte, 33)) + "\n\n" + line, false},
		"root no base64":                {testOrigin + "\n1\n!" + root[1:] + "\n\n" + line, false},
		"root not canonical":            {testOrigin + "\n1\n" + root[:42] + "J=\n\n" + line, false},
		"root without padding":          {testOrigin + "\n1\n" + root[:43] + "\n\n" + line, false},
		"root URL-safe":                 {testOrigin + "\n1\n" + strings.Replace(root, "+", "-", 1) + "\n\n" + line, false},
		"root with a carriage return":   {testOrigin + "\n1\n" + root + "\r\n\n" + line, false},
		"hyphen instead of em dash":     {head + "- " + line[len("— "):], false},
		"no space after the dash":       {head + "—" + line[len("— "):], false},
		"no name":                       {head + "— " + line[len("— w "):], false},
		"empty name":                    {head + rawLine("", 1, 1), false},
		"name with +":                   {head + rawLine("a+b", 1, 1), false},
		"name with U+00A0":              {head + rawLine("a\u00a0b", 1, 1), false},
		"name with a control character": {head + rawLine("a\x01b", 1, 1), false},
		"name with a tab":               {head + rawLine("a\tb", 1, 1), false},
		"name not UTF-8":                {head + rawLine("a\xff", 1, 1), false},
		"name of 255 bytes":             {head + rawLine(strings.Repeat("n", 255), 1, 1), true},
		"name of 256 bytes":             {head + rawLine(strings.Repeat("n", 256), 1, 1), false},
		"no signature":                  {head + "— w\n", false},
		"empty signature":               {head + "— w \n", false},
		"key ID only":                   {head + rawLine("w", 1, 0), false},
		"signature no base64":           {head + "— w !AAAAAA=\n", false},
		"signature not canonical":       {head + "— w AQAAAAB=\n", false},
		"not canonical, below in ASCII": {head + "— w AQAAAA+=\n", false}, // for AQAAAA8=
		"bad name, not canonical":       {head + "— a+b AQAAAAB=\n", false},
		"signature with spaces":         {head + strings.TrimSuffix(line, "\n") + " \n", false},
		"signature with a return":       {head + strings.TrimSuffix(line, "\n") + "\r\n", false},
		"same name, other key ID":       {head + line + rawLine("w", 2, 1), true},
		"other name, same key ID":       {head + line + rawLine("v", 1, 1), true},
		"earlier name, same key ID":     {head + rawLine("v", 1, 1) + line, true},
		"repeated line":                 {head + line + line, false},
		"same key, other signature":     {head + line + rawLine("w", 1, 2), false},
		"same key, not adjacent":        {head + line + rawLine("v", 1, 1) + rawLine("w", 1, 2), false},
	} {
		n, err := ParseNote([]byte(tc.note), testOrigin)
		if (err == nil) != tc.ok || (!tc.ok && !errors.Is(err, ErrMalformed)) {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !tc.ok {
			if n.Origin != "" || n.Lines != nil {
				t.Errorf("%s: a refused note is returned", name)
			}
			continue
		}
		if !bytes.Equal(n.Encode(), []byte(tc.note)) {
			t.Errorf("%s: encodes differently", name)
		}
	}
}

// The size limits hold before anything is decoded (docs/engineering.md, attack surface).
func TestNoteBoundAllocations(t *testing.T) {
	note, key := make([]byte, MaxNote+1), "nn+0+"+strings.Repeat("A", MaxVerifierKey+1-len("nn+0+"))
	if n := testing.AllocsPerRun(20, func() { _, _ = ParseNote(note, testOrigin) }); n != 0 {
		t.Errorf("oversized note: %v allocations", n)
	}
	if n := testing.AllocsPerRun(20, func() { _, _ = ParseNote(note[1:], testOrigin) }); n == 0 {
		t.Error("a note of exactly MaxNote bytes was not parsed")
	}
	if n := testing.AllocsPerRun(20, func() { _, _ = ParseVerifierKey(key) }); n != 0 {
		t.Errorf("oversized key: %v allocations", n)
	}
	if n := testing.AllocsPerRun(20, func() { _, _ = ParseVerifierKey(key[1:]) }); n == 0 {
		t.Error("a key of exactly MaxVerifierKey bytes was not parsed")
	}
}

func TestSign(t *testing.T) {
	c := testCheckpoint()
	s := logSigner(t)
	l := signLine(t, s, c, 0)
	k := NewVerifierKey(s.Key())
	if l.Name != testOrigin || l.KeyID != k.id || len(l.Sig) != 64 {
		t.Fatalf("%+v", l)
	}
	if l, err := Sign(s, c, 1); !errors.Is(err, ErrMalformed) || l.Name != "" || l.Sig != nil {
		t.Fatalf("log line with a time: %v", err)
	}
}

func TestCheckLog(t *testing.T) {
	n := testNote(t)
	key := NewVerifierKey(logSigner(t).Key())
	if ok, err := n.CheckLog(key); err != nil || !ok {
		t.Fatalf("valid line: %v %v", ok, err)
	}
	// Without the line, and with a line of another key under the origin's name: not signed, but no error (CO-4).
	for name, lines := range map[string][]Line{
		"no line":     n.Lines[1:],
		"another key": {signLine(t, signerOf(t, testOrigin, crypto.NoteEd25519, 9), n.Checkpoint, 0)},
	} {
		if ok, err := (Note{n.Checkpoint, lines}).CheckLog(key); err != nil || ok {
			t.Errorf("%s: %v %v", name, ok, err)
		}
	}
	// An invalid line of the key: the whole note is malformed.
	bad := Note{n.Checkpoint, []Line{n.Lines[0]}}
	bad.Size++
	if ok, err := bad.CheckLog(key); !errors.Is(err, ErrMalformed) || ok {
		t.Errorf("invalid line: %v %v", ok, err)
	}
	// Keys that are no log key of the origin.
	for name, s := range map[string]*crypto.NoteSigner{
		"other name":       signerOf(t, "vault.example.org/symbolon-tlog/2", crypto.NoteEd25519, 1),
		"earlier name":     signerOf(t, "a", crypto.NoteEd25519, 1),
		"co-signature key": signerOf(t, testOrigin, crypto.NoteCosignEd25519, 1),
		"witness key":      signerOf(t, "witness.example/w1", crypto.NoteCosignEd25519, 2),
	} {
		if ok, err := n.CheckLog(NewVerifierKey(s.Key())); !errors.Is(err, ErrMalformed) || ok {
			t.Errorf("%s: %v %v", name, ok, err)
		}
	}
}

// externalNote is a case of spec/test-vectors/external/c2sp (README there).
type externalNote struct {
	TcID    int    `json:"tcId"`
	Comment string `json:"comment"`
	Origin  string `json:"origin"`
	VKey    string `json:"vkey"`
	Note    string `json:"note"`
	Result  string `json:"result"`
	Time    uint64 `json:"time"`
}

// TestExternalNotes runs the C2SP notes of other implementations: the examples of the specifications, torchwood's
// (litewitness, with ML-DSA-44) and co-signatures made by transparency-dev/formats and x/mod.
func TestExternalNotes(t *testing.T) {
	for file, want := range map[string]map[string]int{
		"spec_examples.json":         {"malformed": 1, "noKey": 1},
		"torchwood_litewitness.json": {"valid": 5, "malformed": 3},
		"reference_signers.json":     {"valid": 5},
	} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "spec", "test-vectors", "external", "c2sp", file))
		if err != nil {
			t.Fatal(err)
		}
		var v struct{ Tests []externalNote }
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatal(err)
		}
		got := map[string]int{}
		for _, tc := range v.Tests {
			got[tc.Result]++
			if err := tc.run(); err != nil {
				t.Errorf("%s %d (%s): %v", file, tc.TcID, tc.Comment, err)
			}
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("%s: cases %v, want %v", file, got, want)
		}
	}
}

func (tc externalNote) run() error {
	n, err := ParseNote([]byte(tc.Note), tc.Origin)
	if (err == nil) == (tc.Result == "malformed") {
		return fmt.Errorf("ParseNote: %w", err)
	}
	if err == nil && string(n.Encode()) != tc.Note {
		return errors.New("encodes differently")
	}
	if tc.Result == "noKey" {
		return nil
	}
	k, err := ParseVerifierKey(tc.VKey)
	if err != nil {
		return fmt.Errorf("ParseVerifierKey: %w", err)
	}
	if tc.Result == "malformed" {
		return nil
	}
	l, ok := n.line(k.key.Name(), k.id)
	if !ok {
		return errors.New("no line of the key")
	}
	time, err := k.key.Verify(n.Checkpoint, l.Sig)
	if (err == nil) != (tc.Result == "valid") || time != tc.Time {
		return fmt.Errorf("Verify: time %d, %w", time, err)
	}
	return nil
}
