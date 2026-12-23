// Command cbordiff is the Go half of the differential CBOR test (spec/review-draft0.md C6; docs/engineering.md,
// testing standard 9). It collects a corpus of CBOR inputs (the core/cbor fuzz corpus, hand-written edge cases, all
// inputs of one and two bytes, and seeded random canonical, deviant and mutated encodings), decodes every input with
// core/cbor into an `any` and writes the verdict (accepted or rejected with a reason category) and the decoded value
// in a typed JSON form to a report. check.py decodes the same inputs with Python cbor2 and compares.
//
// core/cbor is intentionally stricter than cbor2 (canonical form only, no tags, no indefinite lengths, no duplicate
// keys, no NaN/Inf, no trailing data, nesting limit, no floats, text map keys only). Two outcomes of the comparison are
// failures: core/cbor accepts an input that cbor2 rejects, or both accept and the decoded values differ. A third is
// found here without cbor2: cbor.Unmarshal has to read back every encoding of cbor.Marshal of a value that the
// encoding rules allow, and to refuse, with cbor.ErrType, every other one (roundTrip).
//
// The program is a development tool in its own module and is not shipped.
package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"math/big"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	fx "github.com/fxamacker/cbor/v2"

	"github.com/WayneNani/symbolon/core/cbor"
)

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(s string) error { *m = append(*m, s); return nil }

// Report is the JSON document read by check.py.
type Report struct {
	Tool  string       `json:"tool"`
	Seed  uint64       `json:"seed"`
	Count int          `json:"count"`
	Stats Stats        `json:"stats"`
	Cases []CaseResult `json:"cases"`
}

// Stats summarises the Go side.
type Stats struct {
	Accepted int            `json:"accepted"`
	Rejected map[string]int `json:"rejected"`
	ByOrigin map[string]int `json:"by_origin"`
	Marshal  Marshal        `json:"marshal"`
}

// Marshal counts what cbor.Unmarshal makes of random Go values encoded by cbor.Marshal.
type Marshal struct {
	Allowed   int `json:"allowed"`   // values the encoding rules allow (01 EN-1…EN-3)
	Forbidden int `json:"forbidden"` // values with a float or a map key that is not text
	Rejected  int `json:"rejected"`  // allowed values that cbor.Unmarshal rejects (must be 0)
	Accepted  int `json:"accepted"`  // forbidden values not rejected with cbor.ErrType (must be 0)
}

// err names the direction in which cbor.Marshal and cbor.Unmarshal disagree, if they do.
func (m Marshal) err() error {
	if m.Rejected > 0 || m.Accepted > 0 {
		return fmt.Errorf("of the values encoded by cbor.Marshal, cbor.Unmarshal rejects %d of %d allowed ones and does "+
			"not reject %d of %d with floats or non-text keys", m.Rejected, m.Allowed, m.Accepted, m.Forbidden)
	}
	return nil
}

// CaseResult is core/cbor's verdict on one input.
type CaseResult struct {
	Origin string `json:"origin"`
	Hex    string `json:"hex"`
	Accept bool   `json:"accept"`
	Reason string `json:"reason,omitempty"`
	Error  string `json:"error,omitempty"`
	Value  any    `json:"value,omitempty"`
}

func main() {
	var corpora multiFlag
	out := flag.String("out", "", "report path (required)")
	seed := flag.Uint64("seed", 1, "seed of the case generator (the corpus is deterministic per seed)")
	n := flag.Int("n", 20000, "number of generated random data items")
	flag.Var(&corpora, "corpus", "directory of Go fuzz corpus files (repeatable; missing directories are skipped)")
	flag.Parse()
	if *out == "" {
		flag.Usage()
		os.Exit(2)
	}
	c := newCorpus()
	for _, dir := range corpora {
		before := len(c.order)
		if err := c.addFuzzDir(dir); err != nil {
			fmt.Fprintln(os.Stderr, "cbordiff:", err)
			os.Exit(1)
		}
		fmt.Printf("cbordiff: %d new inputs from %s\n", len(c.order)-before, dir)
	}
	c.addSeeds()
	c.addExhaustive()
	marshal := c.addGenerated(*seed, *n)

	rep := Report{Tool: "cbordiff", Seed: *seed, Stats: Stats{Rejected: map[string]int{}, ByOrigin: map[string]int{}}}
	rep.Stats.Marshal = marshal
	for _, k := range c.order {
		r := verdict(k.data)
		r.Origin = k.origin
		if r.Accept {
			rep.Stats.Accepted++
		} else {
			rep.Stats.Rejected[r.Reason]++
		}
		rep.Stats.ByOrigin[k.origin]++
		rep.Cases = append(rep.Cases, r)
	}
	rep.Count = len(rep.Cases)
	if err := writeJSON(*out, &rep); err != nil {
		fmt.Fprintln(os.Stderr, "cbordiff:", err)
		os.Exit(1)
	}
	fmt.Printf("cbordiff: %d cases (%d accepted by core/cbor), report %s\n", rep.Count, rep.Stats.Accepted, *out)
	if err := marshal.err(); err != nil {
		fmt.Fprintln(os.Stderr, "cbordiff:", err)
		os.Exit(1)
	}
}

func writeJSON(path string, v any) error {
	f, err := os.Create(path) //nolint:gosec // path is a command-line argument of a developer tool
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	enc := json.NewEncoder(w)
	if err := enc.Encode(v); err != nil {
		_ = f.Close()
		return err
	}
	if err := w.Flush(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// verdict decodes data with core/cbor.
func verdict(data []byte) CaseResult {
	r := CaseResult{Hex: hex.EncodeToString(data)}
	var v any
	if err := cbor.Unmarshal(data, &v); err != nil {
		r.Reason = classify(err)
		r.Error = truncate(err.Error(), 160)
		return r
	}
	r.Accept = true
	tv, err := typed(v)
	if err != nil {
		// Accepted but not representable: check.py reports this as a value mismatch.
		r.Reason = "untyped"
		r.Error = err.Error()
		return r
	}
	r.Value = tv
	return r
}

// classify maps a core/cbor error to a reason category. check.py explains each category as intentional strictness.
func classify(err error) string {
	if errors.Is(err, cbor.ErrNotCanonical) {
		return "non-canonical"
	}
	if errors.Is(err, cbor.ErrTooLarge) {
		return "too-large"
	}
	if errors.Is(err, cbor.ErrType) {
		return "type"
	}
	msg := err.Error()
	for _, c := range []struct{ substr, reason string }{
		// Malformed heads first: their messages name the major type ("... for type tag").
		{"invalid additional information", "malformed"},
		{"indefinite-length", "indefinite-length"},
		{"CBOR tag isn't allowed", "tag"},
		{"duplicate map key", "duplicate-key"},
		{"invalid UTF-8", "invalid-utf8"},
		{"NaN", "nan-inf"},
		{"Inf", "nan-inf"},
		{"infinity", "nan-inf"},
		{"max nested level", "depth"},
		{"exceeded max number of elements", "limit"},
		{"exceeded max number of key-value pairs", "limit"},
		{"extraneous data", "trailing-data"},
		{"unexpected EOF", "truncated"},
		{"EOF", "truncated"},
		{"invalid map key type", "map-key-type"},
		{"invalid simple value", "malformed"},
		{`unexpected "break" code`, "malformed"},
		{"integer overflow", "length-overflow"},
		{"overflows", "int-range"},
	} {
		if strings.Contains(msg, c.substr) {
			return c.reason
		}
	}
	return "other"
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// typed converts a value decoded into `any` by core/cbor into the language-neutral JSON form shared with check.py:
// {"int": "<decimal>"}, {"bytes": "<hex>"}, {"text": s}, {"float": "<hex of IEEE 754 binary64 bits>"},
// {"bool": b}, {"null": true}, {"simple": n}, {"array": [...]}, {"map": [[k, v], ...]} (order not significant).
func typed(v any) (any, error) {
	switch x := v.(type) {
	case nil:
		return map[string]any{"null": true}, nil
	case bool:
		return map[string]any{"bool": x}, nil
	case uint64:
		return map[string]any{"int": strconv.FormatUint(x, 10)}, nil
	case int64:
		return map[string]any{"int": strconv.FormatInt(x, 10)}, nil
	case big.Int:
		return map[string]any{"int": x.String()}, nil
	case *big.Int:
		return map[string]any{"int": x.String()}, nil
	case float64:
		return map[string]any{"float": fmt.Sprintf("%016x", math.Float64bits(x))}, nil
	case float32:
		return map[string]any{"float": fmt.Sprintf("%016x", math.Float64bits(float64(x)))}, nil
	case []byte:
		return map[string]any{"bytes": hex.EncodeToString(x)}, nil
	case fx.ByteString:
		return map[string]any{"bytes": hex.EncodeToString([]byte(x))}, nil
	case string:
		return map[string]any{"text": x}, nil
	case fx.SimpleValue:
		return map[string]any{"simple": int(x)}, nil
	case []any:
		arr := make([]any, 0, len(x))
		for _, e := range x {
			te, err := typed(e)
			if err != nil {
				return nil, err
			}
			arr = append(arr, te)
		}
		return map[string]any{"array": arr}, nil
	case map[any]any:
		pairs := make([][2]any, 0, len(x))
		for k, e := range x {
			tk, err := typed(k)
			if err != nil {
				return nil, err
			}
			te, err := typed(e)
			if err != nil {
				return nil, err
			}
			pairs = append(pairs, [2]any{tk, te})
		}
		// Deterministic report; check.py sorts again with its own key function.
		sort.Slice(pairs, func(i, j int) bool { return jsonKey(pairs[i][0]) < jsonKey(pairs[j][0]) })
		return map[string]any{"map": pairs}, nil
	default:
		return nil, fmt.Errorf("unsupported decoded type %T", v)
	}
}

func jsonKey(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// corpus is an insertion-ordered set of inputs; the first origin of a duplicate input wins.
type corpus struct {
	seen  map[string]bool
	order []entry
}

type entry struct {
	origin string
	data   []byte
}

func newCorpus() *corpus { return &corpus{seen: map[string]bool{}} }

func (c *corpus) add(origin string, data []byte) {
	if len(data) > cbor.MaxInput {
		return
	}
	k := string(data)
	if c.seen[k] {
		return
	}
	c.seen[k] = true
	c.order = append(c.order, entry{origin: origin, data: bytes.Clone(data)})
}

// addFuzzDir adds every file in dir that is in the Go fuzz corpus format with a single []byte argument.
func (c *corpus) addFuzzDir(dir string) error {
	ents, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name())) //nolint:gosec // corpus directory given by the developer
		if err != nil {
			return err
		}
		data, err := parseFuzzFile(raw)
		if err != nil {
			return fmt.Errorf("%s: %w", filepath.Join(dir, e.Name()), err)
		}
		c.add("fuzz-corpus", data)
	}
	return nil
}

// parseFuzzFile parses the "go test fuzz v1" format with exactly one []byte value.
func parseFuzzFile(raw []byte) ([]byte, error) {
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	if len(lines) != 2 || lines[0] != "go test fuzz v1" {
		return nil, errors.New("not a single-value go fuzz corpus file")
	}
	lit, ok := strings.CutPrefix(lines[1], "[]byte(")
	if !ok {
		return nil, errors.New("corpus value is not []byte")
	}
	lit, ok = strings.CutSuffix(lit, ")")
	if !ok {
		return nil, errors.New("malformed []byte literal")
	}
	s, err := strconv.Unquote(lit)
	if err != nil {
		return nil, fmt.Errorf("malformed []byte literal: %w", err)
	}
	return []byte(s), nil
}

// addSeeds adds the FuzzUnmarshal seeds, the rejection table of core/cbor's tests and further edge cases.
func (c *corpus) addSeeds() {
	seeds := []string{
		// FuzzUnmarshal seeds and TestUnmarshalRejects (core/cbor/cbor_test.go).
		"00", "a26161016162617a", "83010203", "1817", "9f0102ff", "c11a514b67b0", "f97e00",
		"a2617a016161" + "02", "a2616101616102", "5f4101ff", "a3616101616262787861780a", "62c328", "f97c00",
		"0101", "62c3", "a361610161626178616340",
		// Integer boundaries, minimal and non-minimal heads.
		"17", "1818", "18ff", "190100", "19ffff", "1a00010000", "1affffffff", "1b0000000100000000",
		"1b7fffffffffffffff", "1b8000000000000000", "1bffffffffffffffff", "1900ff", "1a0000ffff", "1b00000000ffffffff",
		"20", "37", "3818", "38ff", "3b7fffffffffffffff", "3b8000000000000000", "3bffffffffffffffff",
		// Floats: shortest form, wider than needed, subnormals, signed zero, NaN payloads, infinities.
		"f90000", "f98000", "f93c00", "f93e00", "f97bff", "f90001", "f90400", "fa3f800000", "fb3ff0000000000000",
		"fa47c35000", "fa7f7fffff", "fb7fefffffffffffff", "fb0000000000000001", "fb3fb999999999999a",
		"f9fc00", "fa7fc00000", "fb7ff8000000000000", "f97e01", "fa7f800000", "fb7ff0000000000000",
		// Simple values and reserved encodings.
		"f4", "f5", "f6", "f7", "e0", "f3", "f820", "f8ff", "f818", "f81f", "fc", "fd", "fe", "ff",
		// Strings.
		"40", "60", "6161", "4101", "5800", "7800", "5818" + strings.Repeat("00", 24), "62c3a9", "63e282ac",
		"64f09f9880", "63eda080", "62c080", "64f4908080", "6165cc81", "7f6161ff",
		// Arrays, maps, nesting.
		"80", "a0", "8100", "820102", "a1616100", "a201020304", "a203040102", "a1800102", "a1a00102", "a1f600",
		"a1f93c0001", "a14100" + "01", "a2410001410101", "a2410101410001", "bf6161ff",
		strings.Repeat("81", 15) + "00", strings.Repeat("81", 16) + "00", strings.Repeat("81", 17) + "00",
		// Tags (all rejected by core/cbor).
		"c074323031332d30332d32315432303a30343a30305a", "c249010000000000000000", "c349010000000000000000",
		"d818420100", "d9d9f700", "d82a4100",
	}
	for _, s := range seeds {
		b, err := hex.DecodeString(s)
		if err != nil {
			panic("bad seed " + s)
		}
		c.add("seed", b)
	}
}

// addExhaustive adds every input of length 0, 1 and 2.
func (c *corpus) addExhaustive() {
	c.add("exhaustive", nil)
	for i := range 256 {
		c.add("exhaustive", []byte{byte(i)})
	}
	for i := range 65536 {
		c.add("exhaustive", []byte{byte(i >> 8), byte(i)})
	}
}

// addGenerated adds n seeded random data items, each in canonical form, in a deviant form and mutated, plus encodings
// of random Go values by cbor.Marshal, which it also checks against cbor.Unmarshal.
func (c *corpus) addGenerated(seed uint64, n int) Marshal {
	rng := rand.New(rand.NewPCG(seed, 0x5eed_cb02))
	var m Marshal
	for range n {
		canon := (&gen{rng: rng}).item(0)
		c.add("gen-canonical", canon)
		dev := (&gen{rng: rng, dev: 0.15}).item(0)
		c.add("gen-deviant", dev)
		c.add("gen-mutated", mutate(rng, canon))
		c.add("gen-mutated", mutate(rng, dev))

		v := randomGoValue(rng, 0)
		b, err := cbor.Marshal(v)
		if err != nil {
			continue
		}
		c.add("marshal", b)
		m.roundTrip(v, b)
	}
	return m
}

// roundTrip checks cbor.Unmarshal on b, the encoding of v.
func (m *Marshal) roundTrip(v any, b []byte) {
	var back any
	err := cbor.Unmarshal(b, &back)
	if allowed(v) {
		m.Allowed++
		if err != nil {
			m.Rejected++
		}
		return
	}
	m.Forbidden++
	if !errors.Is(err, cbor.ErrType) {
		m.Accepted++
	}
}

// allowed reports whether the encoding rules (01 EN-1…EN-3) allow a value of randomGoValue: no float and no map key
// that is not text, at any depth. cbor.Marshal encodes both, since the types of core/ hold neither and the tests of
// the decoders need them; cbor.Unmarshal rejects both.
func allowed(v any) bool {
	switch x := v.(type) {
	case float64:
		return false
	case []any:
		for _, e := range x {
			if !allowed(e) {
				return false
			}
		}
	case map[string]any:
		for _, e := range x {
			if !allowed(e) {
				return false
			}
		}
	case map[uint64]any:
		return len(x) == 0 // an empty map has no key to object to
	}
	return true
}

func mutate(rng *rand.Rand, b []byte) []byte {
	out := bytes.Clone(b)
	switch rng.IntN(4) {
	case 0: // truncate
		if len(out) > 0 {
			out = out[:rng.IntN(len(out))]
		}
	case 1: // flip a byte
		if len(out) > 0 {
			out[rng.IntN(len(out))] ^= byte(1 + rng.IntN(255))
		}
	case 2: // insert a byte
		i := rng.IntN(len(out) + 1)
		out = append(out[:i], append([]byte{byte(rng.IntN(256))}, out[i:]...)...)
	default: // trailing byte
		out = append(out, byte(rng.IntN(256)))
	}
	return out
}

func randomGoValue(rng *rand.Rand, depth int) any {
	k := rng.IntN(9)
	if depth >= 3 {
		k = rng.IntN(6)
	}
	switch k {
	case 0:
		return rng.Uint64() >> rng.IntN(64)
	case 1:
		return -int64(rng.Uint64()>>(1+rng.IntN(63))) - 1
	case 2:
		return randomText(rng, false)
	case 3:
		b := make([]byte, rng.IntN(40))
		for i := range b {
			b[i] = byte(rng.IntN(256))
		}
		return b
	case 4:
		return randomFloat(rng)
	case 5:
		return rng.IntN(2) == 0
	case 6:
		arr := make([]any, rng.IntN(5))
		for i := range arr {
			arr[i] = randomGoValue(rng, depth+1)
		}
		return arr
	case 7:
		m := map[string]any{}
		for range rng.IntN(5) {
			m[randomText(rng, false)] = randomGoValue(rng, depth+1)
		}
		return m
	default:
		m := map[uint64]any{}
		for range rng.IntN(5) {
			m[rng.Uint64()>>rng.IntN(64)] = randomGoValue(rng, depth+1)
		}
		return m
	}
}

var interestingFloats = []float64{
	0, math.Copysign(0, -1), 1, -1, 1.5, 0.5, 65504, 65505, 1e-5, 5.960464477539063e-8, 6.103515625e-05,
	3.4028234663852886e38, 1.401298464324817e-45, 1e300, 0.1, math.Pi, math.SmallestNonzeroFloat64,
	math.MaxFloat64, 100000, 1.0e10, -4.1,
}

// randomFloat never returns NaN or Inf (cbor.Marshal rejects them; gen adds them as deviant cases).
func randomFloat(rng *rand.Rand) float64 {
	switch rng.IntN(4) {
	case 0:
		return interestingFloats[rng.IntN(len(interestingFloats))]
	case 1: // exactly representable in binary16
		return float64(halfToFloat32(uint16(rng.IntN(0x7c00)) | uint16(rng.IntN(2))<<15))
	case 2: // exactly representable in binary32
		f := math.Float32frombits(rng.Uint32())
		if math.IsNaN(float64(f)) || math.IsInf(float64(f), 0) {
			return 2.5
		}
		return float64(f)
	default:
		f := math.Float64frombits(rng.Uint64())
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return -2.5
		}
		return f
	}
}

var textPalette = []string{"a", "z", "0", " ", "~", "é", "é", "ß", "€", "中", "😀", " ", "�", "Å", "Å", "\x7f", "\x00"}

func randomText(rng *rand.Rand, invalid bool) string {
	var sb strings.Builder
	for range rng.IntN(8) {
		sb.WriteString(textPalette[rng.IntN(len(textPalette))])
	}
	if invalid {
		bad := []string{"\x80", "\xc3", "\xc0\x80", "\xed\xa0\x80", "\xf4\x90\x80\x80", "\xff"}
		s := sb.String()
		i := rng.IntN(len(s) + 1)
		return s[:i] + bad[rng.IntN(len(bad))] + s[i:]
	}
	return sb.String()
}
