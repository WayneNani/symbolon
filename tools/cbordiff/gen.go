package main

import (
	"bytes"
	"encoding/binary"
	"math"
	"math/rand/v2"
	"slices"
	"sync"
)

// gen writes random CBOR data items byte by byte. With dev == 0 it writes the core deterministic encoding (RFC 8949
// §4.2.1: minimal heads, definite lengths, map keys sorted bytewise and unique, shortest exact float); with dev > 0
// each construct deviates with probability dev (non-minimal heads, indefinite lengths, unsorted or duplicate keys,
// wider floats, NaN/Inf, tags, undefined, invalid UTF-8, non-hashable map keys).
type gen struct {
	rng *rand.Rand
	dev float64
}

func (g *gen) deviate() bool { return g.dev > 0 && g.rng.Float64() < g.dev }

// head writes an initial byte and argument, minimal unless the generator deviates.
func (g *gen) head(major byte, arg uint64) []byte {
	m := major << 5
	minimal := func() []byte {
		switch {
		case arg < 24:
			return []byte{m | byte(arg)}
		case arg <= math.MaxUint8:
			return []byte{m | 24, byte(arg)}
		case arg <= math.MaxUint16:
			return binary.BigEndian.AppendUint16([]byte{m | 25}, uint16(arg))
		case arg <= math.MaxUint32:
			return binary.BigEndian.AppendUint32([]byte{m | 26}, uint32(arg))
		default:
			return binary.BigEndian.AppendUint64([]byte{m | 27}, arg)
		}
	}
	if !g.deviate() {
		return minimal()
	}
	switch {
	case arg <= math.MaxUint8:
		return binary.BigEndian.AppendUint16([]byte{m | 25}, uint16(arg))
	case arg <= math.MaxUint16:
		return binary.BigEndian.AppendUint32([]byte{m | 26}, uint32(arg))
	case arg <= math.MaxUint32:
		return binary.BigEndian.AppendUint64([]byte{m | 27}, arg)
	default:
		return minimal()
	}
}

var interestingUints = []uint64{
	0, 1, 23, 24, 255, 256, 65535, 65536, math.MaxUint32, math.MaxUint32 + 1, math.MaxInt64, math.MaxInt64 + 1,
	math.MaxUint64,
}

func (g *gen) uint() uint64 {
	if g.rng.IntN(3) == 0 {
		return interestingUints[g.rng.IntN(len(interestingUints))]
	}
	return g.rng.Uint64() >> g.rng.IntN(64)
}

// item writes one data item at the given nesting depth.
func (g *gen) item(depth int) []byte {
	kinds := 11
	if depth >= 4 {
		kinds = 7 // no containers or tags below depth 4
	}
	switch g.rng.IntN(kinds) {
	case 0:
		return g.head(0, g.uint())
	case 1:
		return g.head(1, g.uint())
	case 2:
		return g.byteString()
	case 3:
		return g.textString()
	case 4:
		return g.float()
	case 5:
		return g.simple()
	case 6:
		return g.head(0, uint64(g.rng.IntN(30)))
	case 7, 8:
		return g.array(depth)
	case 9:
		return g.mapItem(depth)
	default:
		if g.deviate() {
			tags := []uint64{0, 1, 2, 3, 24, 32, 55799, g.uint()}
			return append(g.head(6, tags[g.rng.IntN(len(tags))]), g.item(depth+1)...)
		}
		return g.array(depth)
	}
}

func (g *gen) randBytes(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(g.rng.IntN(256))
	}
	return b
}

func (g *gen) length() int {
	if g.rng.IntN(20) == 0 {
		return 24 + g.rng.IntN(300)
	}
	return g.rng.IntN(24)
}

func (g *gen) byteString() []byte {
	data := g.randBytes(g.length())
	if g.deviate() {
		return g.indefiniteString(2, data)
	}
	return append(g.head(2, uint64(len(data))), data...)
}

func (g *gen) textString() []byte {
	data := []byte(randomText(g.rng, g.deviate()))
	if g.deviate() {
		return g.indefiniteString(3, data)
	}
	return append(g.head(3, uint64(len(data))), data...)
}

// indefiniteString splits data into definite chunks of the same major type (RFC 8949 §3.2.3).
func (g *gen) indefiniteString(major byte, data []byte) []byte {
	out := []byte{major<<5 | 31}
	for len(data) > 0 {
		n := 1 + g.rng.IntN(len(data))
		out = append(out, g.head(major, uint64(n))...)
		out = append(out, data[:n]...)
		data = data[n:]
	}
	return append(out, 0xff)
}

func (g *gen) array(depth int) []byte {
	n := g.rng.IntN(5)
	var body []byte
	for range n {
		body = append(body, g.item(depth+1)...)
	}
	if g.deviate() {
		return append(append([]byte{0x9f}, body...), 0xff)
	}
	return append(g.head(4, uint64(n)), body...)
}

func (g *gen) mapKey(depth int) []byte {
	switch g.rng.IntN(6) {
	case 0, 1:
		return g.textString()
	case 2:
		return g.head(0, g.uint())
	case 3:
		return g.head(1, g.uint())
	case 4:
		return g.byteString()
	default:
		if g.deviate() {
			return g.item(depth + 1) // any item, including arrays and maps (not hashable in Go)
		}
		return g.textString()
	}
}

func (g *gen) mapItem(depth int) []byte {
	n := g.rng.IntN(5)
	type kv struct{ k, v []byte }
	var pairs []kv
	for range n {
		pairs = append(pairs, kv{g.mapKey(depth), g.item(depth + 1)})
	}
	if g.deviate() && len(pairs) > 0 {
		pairs = append(pairs, kv{pairs[0].k, g.item(depth + 1)}) // duplicate key
	}
	if !g.deviate() {
		slices.SortStableFunc(pairs, func(a, b kv) int { return bytes.Compare(a.k, b.k) })
		if g.dev == 0 {
			pairs = slices.CompactFunc(pairs, func(a, b kv) bool { return bytes.Equal(a.k, b.k) })
		}
	}
	var body []byte
	for _, p := range pairs {
		body = append(append(body, p.k...), p.v...)
	}
	if g.deviate() {
		return append(append([]byte{0xbf}, body...), 0xff)
	}
	return append(g.head(5, uint64(len(pairs))), body...)
}

func (g *gen) simple() []byte {
	if g.deviate() {
		opts := [][]byte{{0xf7}, {0xf8, byte(g.rng.IntN(32))}, {0xfc}, {0xfd}, {0xfe}}
		return opts[g.rng.IntN(len(opts))]
	}
	switch g.rng.IntN(4) {
	case 0:
		return []byte{0xf4}
	case 1:
		return []byte{0xf5}
	case 2:
		return []byte{0xf6}
	default:
		if g.rng.IntN(2) == 0 {
			return []byte{0xe0 | byte(g.rng.IntN(20))}
		}
		return []byte{0xf8, byte(32 + g.rng.IntN(224))}
	}
}

func (g *gen) float() []byte {
	if g.deviate() {
		specials := [][]byte{
			{0xf9, 0x7e, 0x00}, {0xf9, 0x7c, 0x00}, {0xf9, 0xfc, 0x00}, {0xf9, 0x7e, 0x01},
			{0xfa, 0x7f, 0xc0, 0x00, 0x00}, {0xfb, 0x7f, 0xf8, 0, 0, 0, 0, 0, 1},
		}
		if g.rng.IntN(3) == 0 {
			return specials[g.rng.IntN(len(specials))]
		}
		f := randomFloat(g.rng)
		if g.rng.IntN(2) == 0 {
			return binary.BigEndian.AppendUint64([]byte{0xfb}, math.Float64bits(f))
		}
		if float64(float32(f)) == f {
			return binary.BigEndian.AppendUint32([]byte{0xfa}, math.Float32bits(float32(f)))
		}
		return encodeFloatShortest(f)
	}
	return encodeFloatShortest(randomFloat(g.rng))
}

// encodeFloatShortest encodes a finite float in the shortest of binary16, binary32 and binary64 that preserves it.
func encodeFloatShortest(f float64) []byte {
	f32 := float32(f)
	if float64(f32) == f {
		if h, ok := float32ToHalfExact(f32); ok {
			return binary.BigEndian.AppendUint16([]byte{0xf9}, h)
		}
		return binary.BigEndian.AppendUint32([]byte{0xfa}, math.Float32bits(f32))
	}
	return binary.BigEndian.AppendUint64([]byte{0xfb}, math.Float64bits(f))
}

// halfTable maps the float32 bit pattern of every finite binary16 value to its binary16 encoding.
var halfTable = sync.OnceValue(func() map[uint32]uint16 {
	t := make(map[uint32]uint16, 0x10000)
	for h := range uint32(0x10000) {
		hb := uint16(h)
		if hb&0x7c00 == 0x7c00 {
			continue // Inf/NaN
		}
		t[math.Float32bits(halfToFloat32(hb))] = hb
	}
	return t
})

// float32ToHalfExact returns the binary16 encoding of a finite f if it is exactly representable.
func float32ToHalfExact(f float32) (uint16, bool) {
	h, ok := halfTable()[math.Float32bits(f)]
	return h, ok
}

// halfToFloat32 converts a binary16 bit pattern to float32 (finite values only are used here).
func halfToFloat32(h uint16) float32 {
	sign := uint32(h>>15) << 31
	exp := uint32(h>>10) & 0x1f
	mant := uint32(h) & 0x3ff
	switch {
	case exp == 0 && mant == 0:
		return math.Float32frombits(sign)
	case exp == 0: // subnormal: mant * 2^-24
		v := float32(mant) * float32(math.Ldexp(1, -24))
		if sign != 0 {
			v = -v
		}
		return v
	case exp == 0x1f:
		return math.Float32frombits(sign | 0x7f800000 | mant<<13)
	default:
		return math.Float32frombits(sign | (exp+112)<<23 | mant<<13)
	}
}
