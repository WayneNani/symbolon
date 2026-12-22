package notediff

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"testing"

	fnote "github.com/transparency-dev/formats/note"
	"golang.org/x/mod/sumdb/note"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/tlog"
)

const refused = "refused by both sides"

func sigLine(name string, id byte, n int) string { return line(name, tlog.KeyID{id}, make([]byte, n)) }

func manyLines(n int) string {
	var b strings.Builder
	for i := range n {
		b.WriteString(sigLine("w", byte(i), 1))
	}
	return b.String()
}

// TestParse compares the parsers on notes at and beyond every limit. want lists the expected differences: the libraries
// accept the note, Symbolon refuses it for these rules; none means that both accept, refused that both refuse.
func TestParse(t *testing.T) {
	root := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)) // ends in "c=" with unused bits 00
	empty := tlog.EmptyRoot()
	emptyRoot := base64.StdEncoding.EncodeToString(empty[:])
	text := func(size, root string) string { return origin + "\n" + size + "\n" + root + "\n\n" }
	head, l := text("20852", root), sigLine("w", 1, 1)
	log, co := keys(t)
	full := signed(t, checkpoint(20852), 1000, append([]key{log}, co...)...)
	for _, tc := range []struct {
		name string
		note string
		want []string
	}{
		{"signed by everyone", string(full.Encode()), nil},
		{"one line", head + l, nil},
		{"24 lines", head + manyLines(24), nil},
		{"25 lines", head + manyLines(25), []string{ruleLines}},
		{"100 lines", head + manyLines(100), []string{ruleLines}},
		{"101 lines", head + manyLines(101), []string{refused}},
		{"more than 64 KiB", head + sigLine("w", 1, 50000), []string{ruleSize}},
		{"no line", head, []string{refused}},
		{"no blank line", strings.TrimSuffix(head, "\n") + l, []string{refused}},
		{"no final newline", strings.TrimSuffix(head+l, "\n"), []string{refused}},
		{"line without a signature", head + "— w\n", []string{refused}},
		{"key ID only", head + sigLine("w", 1, 0), []string{refused}},
		{"repeated line", head + l + l, []string{ruleDuplicate}}, // x/mod drops the second silently
		{"same key, other signature", head + l + sigLine("w", 1, 2), []string{ruleDuplicate}},
		{"same name, other key ID", head + l + sigLine("w", 2, 1), nil},
		{"same key ID, other name", head + l + sigLine("v", 1, 1), nil},
		{"signature base64 not canonical", head + "— w AQAAAAB=\n", []string{ruleBase64}},
		{"root base64 not canonical", text("1", root[:42]+"d=") + l, []string{ruleBase64}},
		{"base64 without padding", text("1", root[:43]) + l, []string{refused}},
		{"root with a carriage return", text("1", root+"\r") + l, []string{refused}},
		{"extension line", strings.TrimSuffix(head, "\n") + "ext\n\n" + l, []string{ruleExtension}},
		{"blank line in the text", strings.TrimSuffix(head, "\n") + "\next\n\n" + l, []string{ruleExtension}},
		{"other origin", strings.Replace(head, "/1\n", "/2\n", 1) + l, []string{ruleOrigin}},
		{"empty origin", strings.TrimPrefix(head, origin) + l, []string{refused}},
		{"size with a leading zero", text("020852", root) + l, []string{ruleDecimal}},
		{"size with a sign", text("+1", root) + l, []string{refused}},
		{"no size", text("", root) + l, []string{refused}},
		{"size 2^63 - 1", text("9223372036854775807", root) + l, nil},
		{"size 2^63", text("9223372036854775808", root) + l, []string{ruleMaxSize}},
		{"size 2^64", text("18446744073709551616", root) + l, []string{refused}},
		{"root of 31 bytes", text("1", base64.StdEncoding.EncodeToString(make([]byte, 31))) + l, []string{ruleRoot}},
		{"root of 33 bytes", text("1", base64.StdEncoding.EncodeToString(make([]byte, 33))) + l, []string{ruleRoot}},
		{"empty tree", text("0", emptyRoot) + l, nil},
		{"empty tree, other root", text("0", root) + l, []string{ruleEmpty}},
		{"name of 255 bytes", head + sigLine(strings.Repeat("n", 255), 1, 1), nil},
		{"name of 256 bytes", head + sigLine(strings.Repeat("n", 256), 1, 1), []string{ruleName}},
		{"name with +", head + sigLine("a+b", 1, 1), []string{refused}},
		{"name with U+2003", head + sigLine("a\u2003b", 1, 1), []string{refused}},
		{"name with a control character", head + sigLine("a\x01", 1, 1), []string{refused}},
		{"name with U+007F", head + sigLine("a\x7f", 1, 1), nil},
		{"name not UTF-8", head + sigLine("a\xff", 1, 1), []string{refused}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, rules, ok := compareNote(t, []byte(tc.note))
			got := slices.Clone(rules)
			if !ok && len(rules) == 0 {
				got = []string{refused}
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("differences %q, want %q", got, tc.want)
			}
		})
	}
}

// compareKey compares Symbolon's verdict on a verifier key with every library that knows its type.
func compareKey(t testing.TB, vkey string) (accepted bool, rules []string) {
	t.Helper()
	k, err := tlog.ParseVerifierKey(vkey)
	if err == nil && k.String() != vkey {
		t.Fatalf("%q encodes differently", vkey)
	}
	known := false
	f := strings.SplitN(vkey, "+", 3)
	if len(f) == 3 {
		if raw, derr := base64.StdEncoding.DecodeString(f[2]); derr == nil && len(raw) > 0 {
			typ := crypto.NoteKeyType(raw[0])
			if typ == crypto.NoteEd25519 || typ == crypto.NoteCosignEd25519 || typ == crypto.NoteCosignMLDSA44 {
				known = true
				for lib, ref := range references(vkey, typ) {
					v, rerr := ref()
					if rerr != nil {
						if err == nil {
							t.Fatalf("Symbolon accepts a key %s refuses (%v): %q", lib, rerr, vkey)
						}
						continue
					}
					r := keyRules(vkey, v)
					if (err == nil) != (len(r) == 0) {
						t.Fatalf("%q: Symbolon %v, %s accepts, broken rules %q", vkey, err, lib, r)
					}
					if len(r) > len(rules) {
						rules = r
					}
					if err == nil && (v.Name() != f[0] || fmt.Sprintf("%08x", v.KeyHash()) != f[1]) {
						t.Fatalf("%s reads %q as %s+%08x", lib, vkey, v.Name(), v.KeyHash())
					}
				}
			}
		}
	}
	if err == nil && !known {
		t.Fatalf("Symbolon accepts a key of a type it must not know: %q", vkey)
	}
	return err == nil, rules
}

func TestVerifierKeys(t *testing.T) {
	log, co := keys(t)
	for _, k := range append(co, log, newKey(t, strings.Repeat("n", 255), crypto.NoteCosignMLDSA44, 9)) {
		if ok, _ := compareKey(t, k.vkey); !ok {
			t.Errorf("type %d refused", k.typ)
		}
	}
	// vkey builds the text form of any bytes with the right key ID.
	vkey := func(name string, typ byte, pub []byte) string {
		data := append([]byte{typ}, pub...)
		h := crypto.Hash([]byte(name+"\n"), data)
		return fmt.Sprintf("%s+%x+%s", name, h[:4], base64.StdEncoding.EncodeToString(data))
	}
	identity := append([]byte{1}, make([]byte, 31)...)
	noPoint := append([]byte{2}, make([]byte, 31)...)
	f := strings.SplitN(co[0].vkey, "+", 3)
	id := strings.ToUpper(f[1])
	ml := strings.TrimSuffix(co[1].vkey, "=")
	last := ml[len(ml)-1]
	for name, tc := range map[string]struct {
		vkey string
		want []string
	}{
		"identity, log key":       {vkey("w", 1, identity), []string{rulePoint}},
		"identity, co-signer":     {vkey("w", 4, identity), []string{rulePoint}},
		"no point":                {vkey("w", 4, noPoint), []string{rulePoint}},
		"name of 256 bytes":       {vkey(strings.Repeat("n", 256), 4, co[0].signer.Key().Bytes()), []string{ruleName}},
		"key ID in upper case":    {f[0] + "+" + id + "+" + f[2], []string{ruleHex}},
		"key ID of another key":   {f[0] + "+00000000+" + f[2], []string{ruleKeyID}},
		"base64 not canonical":    {ml[:len(ml)-1] + string(last+1) + "=", []string{ruleBase64}},
		"ECDSA key":               {vkey("w", 2, identity), nil},
		"Ed25519 key of 31 bytes": {vkey("w", 1, identity[:31]), nil},
		"short ML-DSA-44 key":     {vkey("w", 6, make([]byte, 1311)), nil},
		"name with a space":       {vkey("a b", 1, co[0].signer.Key().Bytes()), nil},
		"empty name":              {vkey("", 1, co[0].signer.Key().Bytes()), nil},
	} {
		if ok, rules := compareKey(t, tc.vkey); ok || !slices.Equal(rules, tc.want) {
			t.Errorf("%s: accepted %v, differences %q, want %q", name, ok, rules, tc.want)
		}
	}
}

// Another expected difference: formats reads a 0x01 key as the co-signature key 0x04 of the same bytes. Symbolon keeps
// the types apart (CO-1): no co-signer has a 0x01 key.
func TestFormatsLogKey(t *testing.T) {
	log, _ := keys(t)
	v, err := fnote.NewVerifierForCosignatureV1(log.vkey)
	if err != nil {
		t.Fatal(err)
	}
	as4 := newKey(t, origin, crypto.NoteCosignEd25519, 1)
	n := signed(t, checkpoint(5), 1000, as4)
	if _, err := note.Open(n.Encode(), note.VerifierList(v)); err != nil {
		t.Errorf("formats: %v", err)
	}
	if _, err := tlog.NewCosigner(origin, []string{log.vkey}); err == nil {
		t.Error("a co-signer with a log key")
	}
}
