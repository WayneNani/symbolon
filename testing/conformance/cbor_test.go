package conformance

// A minimal deterministic CBOR codec (RFC 8949 §4.2.1) for the structures of the vectors: unsigned and negative
// integers, byte and text strings, arrays, maps with text keys, false, true and null. It is written from the RFC,
// not from core/cbor, and accepts only the canonical form.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"slices"
)

var errCBOR = errors.New("conformance: not canonical CBOR of the supported subset")

// head returns the head of major type m with argument n in its shortest form.
func head(m byte, n uint64) []byte {
	t := m << 5
	switch {
	case n < 24:
		return []byte{t | byte(n)}
	case n <= 0xff:
		return []byte{t | 24, byte(n)}
	case n <= 0xffff:
		return binary.BigEndian.AppendUint16([]byte{t | 25}, uint16(n))
	case n <= 0xffffffff:
		return binary.BigEndian.AppendUint32([]byte{t | 26}, uint32(n))
	default:
		return binary.BigEndian.AppendUint64([]byte{t | 27}, n)
	}
}

// enc returns the deterministic encoding of v (uint64, int64, []byte, string, bool, nil, []any, map[string]any).
func enc(v any) []byte {
	switch x := v.(type) {
	case uint64:
		return head(0, x)
	case int64:
		if x < 0 {
			return head(1, uint64(-1-x))
		}
		return head(0, uint64(x))
	case []byte:
		return append(head(2, uint64(len(x))), x...)
	case string:
		return append(head(3, uint64(len(x))), x...)
	case bool:
		if x {
			return []byte{0xf5}
		}
		return []byte{0xf4}
	case nil:
		return []byte{0xf6}
	case []any:
		out := head(4, uint64(len(x)))
		for _, e := range x {
			out = append(out, enc(e)...)
		}
		return out
	case map[string]any:
		type pair struct{ k, v []byte }
		var ps []pair
		for k, e := range x {
			ps = append(ps, pair{enc(k), enc(e)})
		}
		slices.SortFunc(ps, func(a, b pair) int { return bytes.Compare(a.k, b.k) })
		out := head(5, uint64(len(ps)))
		for _, p := range ps {
			out = append(append(out, p.k...), p.v...)
		}
		return out
	default:
		panic("conformance: unsupported CBOR value")
	}
}

// dec decodes one canonical document of the supported subset; anything else is errCBOR.
func dec(b []byte) (any, error) {
	v, rest, err := item(b, 0)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 {
		return nil, errCBOR
	}
	if !bytes.Equal(enc(v), b) {
		return nil, errCBOR // not the deterministic encoding (heads, key order, duplicates)
	}
	return v, nil
}

func item(b []byte, depth int) (any, []byte, error) {
	if len(b) == 0 || depth > 16 {
		return nil, nil, errCBOR
	}
	m, ai := b[0]>>5, b[0]&0x1f
	if m == 7 {
		switch b[0] {
		case 0xf4:
			return false, b[1:], nil
		case 0xf5:
			return true, b[1:], nil
		case 0xf6:
			return nil, b[1:], nil
		}
		return nil, nil, errCBOR
	}
	n, b, err := argument(ai, b[1:])
	if err != nil {
		return nil, nil, err
	}
	switch m {
	case 0:
		return n, b, nil
	case 1:
		if n >= 1<<63 {
			return nil, nil, errCBOR
		}
		return -1 - int64(n), b, nil
	case 2, 3:
		if uint64(len(b)) < n {
			return nil, nil, errCBOR
		}
		if m == 2 {
			return bytes.Clone(b[:n]), b[n:], nil
		}
		return string(b[:n]), b[n:], nil
	case 4:
		out := []any{}
		for range n {
			var e any
			if e, b, err = item(b, depth+1); err != nil {
				return nil, nil, err
			}
			out = append(out, e)
		}
		return out, b, nil
	case 5:
		out := map[string]any{}
		for range n {
			var k, e any
			if k, b, err = item(b, depth+1); err != nil {
				return nil, nil, err
			}
			ks, ok := k.(string)
			if !ok {
				return nil, nil, errCBOR
			}
			if e, b, err = item(b, depth+1); err != nil {
				return nil, nil, err
			}
			if _, dup := out[ks]; dup {
				return nil, nil, errCBOR
			}
			out[ks] = e
		}
		return out, b, nil
	default:
		return nil, nil, errCBOR // tags
	}
}

func argument(ai byte, b []byte) (uint64, []byte, error) {
	switch {
	case ai < 24:
		return uint64(ai), b, nil
	case ai > 27:
		return 0, nil, errCBOR // indefinite lengths, reserved
	}
	size := 1 << (ai - 24)
	if len(b) < size {
		return 0, nil, errCBOR
	}
	var n uint64
	for _, c := range b[:size] {
		n = n<<8 | uint64(c)
	}
	return n, b[size:], nil
}

// fields decodes a map whose values are all byte strings or unsigned integers and checks that it has exactly the
// given keys.
func fields(b []byte, keys ...string) (map[string]any, error) {
	v, err := dec(b)
	if err != nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok || len(m) != len(keys) {
		return nil, errCBOR
	}
	for _, k := range keys {
		if _, ok := m[k]; !ok {
			return nil, errCBOR
		}
	}
	return m, nil
}
