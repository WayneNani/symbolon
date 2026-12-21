package testvectors

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math"

	fx "github.com/fxamacker/cbor/v2"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/text"
)

// cborSample is the schema of cbor.json: { n: uint, ?b: bytes, ?f: bool, ?l: [uint], ?m: {k: uint, ?long: text},
// ?t: text }.
type cborSample struct {
	N uint64     `cbor:"n"`
	B []byte     `cbor:"b,omitempty"`
	F bool       `cbor:"f,omitempty"`
	L []uint64   `cbor:"l,omitempty"`
	M *cborInner `cbor:"m,omitempty"`
	T string     `cbor:"t,omitempty"`
}

type cborInner struct {
	K    uint64 `cbor:"k"`
	Long string `cbor:"long,omitempty"`
}

// cborClass returns the error class of a decoding error: "not-canonical" or "malformed".
func cborClass(err error) string {
	if errors.Is(err, cbor.ErrNotCanonical) {
		return "not-canonical"
	}
	return "malformed"
}

// cborCheckAny decodes b without a schema (target any, as for a log body or an unknown policy value) and returns
// the error class of a rejection, "" if b is accepted.
func cborCheckAny(b []byte) string {
	var v any
	if err := cbor.Unmarshal(b, &v); err != nil {
		return cborClass(err)
	}
	return ""
}

// cborCheck decodes b into the schema the way a verifier of a signed structure does (01 EN-1…EN-4) and returns the
// error class of a rejection: "not-canonical", "malformed" or "not-nfc"; "" if b is accepted.
func cborCheck(b []byte) string {
	var s cborSample
	if err := cbor.Unmarshal(b, &s); err != nil {
		return cborClass(err)
	}
	texts := []string{s.T}
	if s.M != nil {
		texts = append(texts, s.M.Long)
	}
	for _, t := range texts {
		if text.CheckNFC(t) != nil {
			return "not-nfc"
		}
	}
	return ""
}

func unhexMust(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func genCBOR() (*File, error) {
	f := &File{Construction: "cbor", Spec: "01 §12 (EN-1…EN-4, EN-6); RFC 8949 §4.2.1",
		Notes: "Every vector is one CBOR document (hex) decoded into the schema { n: uint, ?b: bytes, ?f: bool, " +
			"?l: [uint], ?m: { k: uint, ?long: text }, ?t: text } (optional keys absent, never null; unknown keys " +
			"rejected). diag is the RFC 8949 §8 diagnostic notation, informational. A valid document decodes and " +
			"re-encodes to the same bytes; encoders produce exactly these bytes for the value. error: not-canonical " +
			"(decodes, but is not its own canonical encoding), malformed (does not decode into the schema), not-nfc " +
			"(a text value is not in Unicode NFC, EN-4; checked after decoding). Vectors with target \"any\" are " +
			"decoded without a schema (a log body, an unknown policy value, an embedded raw value): EN-1 and EN-2 hold " +
			"there too (no floats, text map keys only, no simple values but false, true and null, canonical and " +
			"without duplicate keys at every depth)."}
	long24 := "abcdefghijklmnopqrstuvwx"
	pos := []struct {
		name string
		v    cborSample
	}{
		{"minimal map", cborSample{}},
		{"uint 23 (immediate)", cborSample{N: 23}},
		{"uint 24 (one byte)", cborSample{N: 24}},
		{"uint 255", cborSample{N: 255}},
		{"uint 256 (two bytes)", cborSample{N: 256}},
		{"uint 65535", cborSample{N: 65535}},
		{"uint 65536 (four bytes)", cborSample{N: 65536}},
		{"uint 2^32-1", cborSample{N: math.MaxUint32}},
		{"uint 2^32 (eight bytes)", cborSample{N: math.MaxUint32 + 1}},
		{"uint 2^64-1", cborSample{N: math.MaxUint64}},
		{"every key, sorted by encoded key", cborSample{N: 1, B: []byte{0x00, 0xff}, F: true, L: []uint64{1, 24, 256},
			M: &cborInner{K: 2, Long: "x"}, T: "Grüße"}},
		{"byte string of 23 bytes", cborSample{B: seq(0, 23)}},
		{"byte string of 24 bytes", cborSample{B: seq(0, 24)}},
		{"text of 24 bytes", cborSample{T: long24}},
		{"nested map: shorter key first", cborSample{M: &cborInner{K: 0, Long: long24}}},
	}
	for _, p := range pos {
		b := mustCBOR(p.v)
		if c := cborCheck(b); c != "" {
			return nil, fmt.Errorf("positive case %q rejected: %s", p.name, c)
		}
		d, err := fx.Diagnose(b)
		if err != nil {
			return nil, err
		}
		f.Vectors = append(f.Vectors, Vector{Name: p.name, Input: map[string]string{"cbor": h(b), "diag": d},
			Valid: true})
	}
	// {n: 5} is a1 61 6e 05; each negative breaks exactly one rule.
	neg := []struct{ name, rule, hex, diag string }{
		{"integer not in shortest form", "EN-1", "a1616e1805", `{"n": 5_0}`},
		{"key length not in shortest form", "EN-1", "a178016e05", `{"n"_0: 5}`},
		{"map length not in shortest form", "EN-1", "b801616e05", `{_0 "n": 5}`},
		{"keys out of order", "EN-1", "a2616e05616241ff", `{"n": 5, "b": h'ff'}`},
		{"indefinite-length map", "EN-1", "bf616e05ff", `{_ "n": 5}`},
		{"indefinite-length byte string", "EN-1", "a261625f4100ff616e05", `{"b": (_ h'00'), "n": 5}`},
		{"tag", "EN-1", "a1616ec105", `{"n": 1(5)}`},
		{"duplicate key", "EN-1", "a2616e05616e06", `{"n": 5, "n": 6}`},
		{"float in place of uint", "EN-1", "a1616ef94500", `{"n": 5.0_1}`},
		{"trailing byte", "EN-1", "a1616e0500", `{"n": 5} 0`},
		{"map key not text", "EN-2", "a20105616e05", `{1: 5, "n": 5}`},
		{"unknown key", "EN-2", "a2616e05617a00", `{"n": 5, "z": 0}`},
		{"null for an absent optional key", "EN-2", "a2616e056174f6", `{"n": 5, "t": null}`},
		{"text not valid UTF-8", "EN-3", "a2616e05617462c328", `{"n": 5, "t": text of the bytes c3 28}`},
		{"text not NFC", "EN-4", "a2616e056174" + h(shortText("Gru\u0308ße")), `{"n": 5, "t": "Gru\u0308ße"}`},
	}
	for _, n := range neg {
		b := unhexMust(n.hex)
		c := cborCheck(b)
		if c == "" {
			return nil, fmt.Errorf("negative case %q was accepted", n.name)
		}
		f.Vectors = append(f.Vectors, Vector{Name: n.name, Input: map[string]string{"cbor": h(b), "diag": n.diag},
			Valid: false, Error: c, Rule: n.rule})
	}
	return genCBORAny(f)
}

// genCBORAny adds the vectors of documents decoded without a schema (review note R1-3/R1-4 of 2026-12-21).
func genCBORAny(f *File) (*File, error) {
	in := func(b []byte, d string) map[string]string {
		return map[string]string{"cbor": h(b), "diag": d, "target": "any"}
	}
	ok := mustCBOR(map[string]any{"x": []any{map[string]any{"a": uint64(1), "bb": int64(-1)}, []byte{0}, "t", true, nil}})
	if c := cborCheckAny(ok); c != "" {
		return nil, fmt.Errorf("positive case rejected: %s", c)
	}
	f.Vectors = append(f.Vectors, Vector{Name: "any: nested values", Valid: true,
		Input: in(ok, `{"x": [{"a": 1, "bb": -1}, h'00', "t", true, null]}`)})
	neg := []struct{ name, rule, hex, diag string }{
		{"any: float", "EN-1", "f93e00", `1.5`},
		{"any: float nested in a map", "EN-1", "a16178f93e00", `{"x": 1.5}`},
		{"any: map key not text", "EN-2", "a10102", `{1: 2}`},
		{"any: byte-string map key", "EN-2", "a1410101", `{h'01': 1}`},
		{"any: simple value", "EN-3", "a16178e0", `{"x": simple(0)}`},
		{"any: undefined", "EN-3", "a16178f7", `{"x": undefined}`},
		{"any: duplicate key nested", "EN-1", "a16178a2616101616102", `{"x": {"a": 1, "a": 2}}`},
		{"any: keys out of order nested", "EN-1", "a16178a2616201616102", `{"x": {"b": 1, "a": 2}}`},
		{"any: integer not in shortest form nested", "EN-1", "a161788118" + "05", `{"x": [5_0]}`},
	}
	for _, n := range neg {
		b := unhexMust(n.hex)
		c := cborCheckAny(b)
		if c == "" {
			return nil, fmt.Errorf("negative case %q was accepted", n.name)
		}
		f.Vectors = append(f.Vectors, Vector{Name: n.name, Input: in(b, n.diag), Valid: false, Error: c, Rule: n.rule})
	}
	return f, nil
}

// shortText returns the CBOR text string of s (fewer than 24 bytes) as bytes, without any check.
func shortText(s string) []byte { return append([]byte{0x60 + byte(len(s))}, s...) } //nolint:gosec // G115: len(s) < 24
