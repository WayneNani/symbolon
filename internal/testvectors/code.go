package testvectors

import (
	"encoding/hex"
	"strings"

	"github.com/WayneNani/symbolon/core/crypto"
)

func hexMust(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func genCode() (*File, error) {
	f := &File{Construction: "code", Spec: "review-draft0 A10",
		Notes: "code = 17 bytes, top 6 bits zero; check = top 10 bits of H(LABEL(\"code-check\") || code); text = " +
			"Crockford Base32 of code(130 bits) || check(10 bits), 7 groups of 4 joined by '-'. op = format or parse."}
	codes := []struct {
		name string
		code []byte
	}{
		{"zero", make([]byte, crypto.CodeSize)},
		{"max", append([]byte{0x03}, hexMust("ffffffffffffffffffffffffffffffff")...)},
		{"pattern", hexMust("0123456789abcdef0123456789abcdef01")},
		{"pattern 2", hexMust("02f0e1d2c3b4a5968778695a4b3c2d1e0f")},
	}
	var pattern string
	for _, c := range codes {
		text, err := crypto.FormatCode(c.code)
		if err != nil {
			return nil, err
		}
		if c.name == "pattern" {
			pattern = text
		}
		f.Vectors = append(f.Vectors, Vector{Name: "format " + c.name, Input: map[string]string{"op": "format", "code": h(c.code)},
			Output: map[string]string{"text": text}, Valid: true})
	}
	bare := strings.ReplaceAll(pattern, "-", "")
	parse := []struct{ name, text string }{
		{"formatted", pattern},
		{"lowercase", strings.ToLower(pattern)},
		{"no separators", bare},
		{"spaces", strings.ReplaceAll(pattern, "-", " ")},
		{"aliases O I L", strings.NewReplacer("0", "O", "1", "l").Replace(pattern)},
	}
	for _, p := range parse {
		code, err := crypto.ParseCode(p.text)
		if err != nil {
			return nil, err
		}
		f.Vectors = append(f.Vectors, Vector{Name: "parse " + p.name, Input: map[string]string{"op": "parse", "text": p.text},
			Output: map[string]string{"code": h(code)}, Valid: true})
	}
	typo := []byte(bare)
	typo[3] = replaceChar(typo[3])
	check := []byte(bare)
	check[27] = replaceChar(check[27])
	neg := []struct{ name, text string }{
		{"typo in data", string(typo)},
		{"wrong checksum", string(check)},
		{"letter U", "U" + bare[1:]},
		{"other symbol", bare[:6] + "*" + bare[7:]},
		{"too short", bare[:27]},
		{"too long", bare + "0"},
		{"tab separator", strings.ReplaceAll(pattern, "-", "\t")},
	}
	for _, n := range neg {
		_, err := crypto.ParseCode(n.text)
		v, err := negative("parse "+n.name, map[string]string{"op": "parse", "text": n.text}, err)
		if err != nil {
			return nil, err
		}
		f.Vectors = append(f.Vectors, v)
	}
	return f, nil
}

// replaceChar returns a different valid Crockford character.
func replaceChar(c byte) byte {
	if c == 'Z' {
		return 'Y'
	}
	return 'Z'
}

func genSafetyNumber() (*File, error) {
	f := &File{Construction: "safety-number", Spec: "review-draft0 A11",
		Notes: "kid_a and kid_b are genesis identity kids; the result must not depend on their order."}
	a, b, c := authority("alice").Kid(), authority("bob").Kid(), authority("carol").Kid()
	var zero, ones crypto.Kid
	for i := range ones {
		ones[i] = 0xff
	}
	pairs := []struct {
		name string
		x, y crypto.Kid
	}{
		{"alice bob", a, b},
		{"bob alice (order independence)", b, a},
		{"alice carol", a, c},
		{"zero ones", zero, ones},
		{"same kid twice", a, a},
	}
	for _, p := range pairs {
		f.Vectors = append(f.Vectors, Vector{Name: p.name, Input: map[string]string{"kid_a": h(p.x[:]), "kid_b": h(p.y[:])},
			Output: map[string]string{"digits": crypto.SafetyNumber(p.x, p.y)}, Valid: true})
	}
	return f, nil
}
