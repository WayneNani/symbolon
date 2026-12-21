package cbor

import (
	"bytes"
	"encoding/binary"
	"errors"
	"unicode/utf8"
)

// ErrType is returned when the input holds a value the encoding rules forbid anywhere (01 EN-1, EN-2): a float, a
// map key that is not a text string, or a simple value other than false, true and null.
var ErrType = errors.New("cbor: float, non-text map key or simple value")

// errUTF8 is the error of a text string that is not valid UTF-8 inside a raw value.
var errUTF8 = errors.New("cbor: decode: invalid UTF-8 text string")

// scan checks every data item of a document the decoder has accepted as well-formed (one item, definite lengths, no
// tags, nesting within MaxNestedLevels, every length inside the input): heads in their shortest form, map keys that
// are text strings in strictly increasing bytewise order (sorted and unique, RFC 8949 §4.2.1), text strings that are
// valid UTF-8, and no floats or simple values other than false, true and null (01 EN-1…EN-3). It reads the bytes
// only and allocates nothing, so it costs little next to the decoding; it reaches the parts a typed target does not
// re-encode (values decoded into any, raw values such as logs.RawCBOR). It returns the rest of the input after the
// item at the start of b.
func scan(b []byte) ([]byte, error) {
	if b[0] >= 0xe0 && (b[0] < 0xf4 || b[0] > 0xf6) { // major type 7 other than false, true, null
		return nil, ErrType
	}
	major, ai := b[0]>>5, b[0]&0x1f
	n, size := argument(ai, b[1:])
	if size != shortestSize(n) {
		return nil, ErrNotCanonical
	}
	b = b[1+size:]
	switch major {
	case 2:
		return b[n:], nil
	case 3:
		if !utf8.Valid(b[:n]) {
			return nil, errUTF8
		}
		return b[n:], nil
	case 4:
		return scanItems(b, n)
	case 5:
		return scanMap(b, n)
	default: // unsigned and negative integers, false, true and null; the decoder forbids tags
		return b, nil
	}
}

// scanItems checks n consecutive items.
func scanItems(b []byte, n uint64) ([]byte, error) {
	var err error
	for range n {
		if b, err = scan(b); err != nil {
			return nil, err
		}
	}
	return b, nil
}

// scanMap checks n key-value pairs: every key a text string, each key's encoding greater than the one before.
func scanMap(b []byte, n uint64) ([]byte, error) {
	var prev []byte // nil sorts before every key: a key's encoding is at least one byte
	for range n {
		if b[0]>>5 != 3 {
			return nil, ErrType
		}
		rest, err := scan(b)
		if err != nil {
			return nil, err
		}
		key := b[:len(b)-len(rest)]
		if bytes.Compare(prev, key) >= 0 {
			return nil, ErrNotCanonical // out of order or duplicate
		}
		prev = key
		if b, err = scan(rest); err != nil {
			return nil, err
		}
	}
	return b, nil
}

// argument returns the argument of a head with additional information ai and the number of bytes it takes after
// the initial byte. The decoder accepted the input, so ai is at most 27 (no indefinite lengths) and the bytes exist.
func argument(ai byte, b []byte) (n uint64, size int) {
	switch ai {
	case 24:
		return uint64(b[0]), 1
	case 25:
		return uint64(binary.BigEndian.Uint16(b)), 2
	case 26:
		return uint64(binary.BigEndian.Uint32(b)), 4
	case 27:
		return binary.BigEndian.Uint64(b), 8
	default:
		return uint64(ai), 0
	}
}

// shortestSize returns the number of bytes after the initial byte that the shortest head with argument n takes.
func shortestSize(n uint64) int {
	switch {
	case n < 24:
		return 0
	case n <= 0xff:
		return 1
	case n <= 0xffff:
		return 2
	case n <= 0xffffffff:
		return 4
	default:
		return 8
	}
}
