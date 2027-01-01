// Package cbor provides the strict, deterministic CBOR encoding used for every structure that Symbolon signs,
// hashes or binds as AEAD associated data (spec/README.md, "Conventions"; spec/01-primitives.md §6).
//
// Encoding follows RFC 8949 §4.2.1 (core deterministic encoding). Decoding is strict: indefinite lengths, tags,
// duplicate map keys, unknown struct fields, invalid UTF-8, floats, map keys that are not text, simple values other
// than false, true and null, and oversized inputs are rejected, and the input must be byte-for-byte identical to its
// own canonical re-encoding, at every depth (also inside values decoded into any or kept as raw bytes).
package cbor

import (
	"bytes"
	"errors"
	"fmt"

	fx "github.com/fxamacker/cbor/v2"
)

// MaxInput is the largest CBOR document this package decodes (16 MiB). Larger payloads (attachments) are chunked.
const MaxInput = 16 << 20

// ErrNotCanonical is returned when the input decodes but is not in canonical form.
var ErrNotCanonical = errors.New("cbor: input is not canonically encoded")

// ErrTooLarge is returned when the input exceeds MaxInput.
var ErrTooLarge = errors.New("cbor: input too large")

var (
	encMode fx.UserBufferEncMode
	decMode fx.DecMode
)

func init() {
	eo := fx.CoreDetEncOptions()
	eo.Time = fx.TimeUnix
	eo.NaNConvert = fx.NaNConvertReject
	eo.InfConvert = fx.InfConvertReject
	eo.IndefLength = fx.IndefLengthForbidden
	eo.TagsMd = fx.TagsForbidden
	encMode = must(eo.UserBufferEncMode())

	do := fx.DecOptions{
		DupMapKey:         fx.DupMapKeyEnforcedAPF,
		IndefLength:       fx.IndefLengthForbidden,
		TagsMd:            fx.TagsForbidden,
		MaxNestedLevels:   16,
		MaxArrayElements:  65536,
		MaxMapPairs:       4096,
		ExtraReturnErrors: fx.ExtraDecErrorUnknownField,
		FieldNameMatching: fx.FieldNameMatchingCaseSensitive,
		UTF8:              fx.UTF8RejectInvalid,
		NaN:               fx.NaNDecodeForbidden,
		Inf:               fx.InfDecodeForbidden,
	}
	decMode = must(do.DecMode())
}

// must panics on a configuration error. Only used at package initialisation with constant options.
func must[T any](v T, err error) T {
	if err != nil {
		panic(fmt.Sprintf("cbor: invalid options: %v", err))
	}
	return v
}

// Marshal returns the canonical CBOR encoding of v.
func Marshal(v any) ([]byte, error) {
	b, err := encMode.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("cbor: encode: %w", err)
	}
	return b, nil
}

// Fits reports whether Unmarshal can decode b, an encoding written by Marshal, as far as its size and the length of its
// lists go: ErrTooLarge otherwise. It allocates nothing, so that a writer can check a large document before it replaces
// a stored one.
func Fits(b []byte) error {
	if len(b) > MaxInput {
		return ErrTooLarge
	}
	if decMode.Wellformed(b) != nil { // Marshal writes well-formed items: only a limit of init can refuse them
		return ErrTooLarge
	}
	return nil
}

// Unmarshal strictly decodes data into v and verifies that data is the canonical encoding of the decoded value.
// v must be a non-nil pointer. On error, v may be partially written and must not be used.
//
// After decoding, scan checks every data item of the document, so that the rules of 01 EN-1…EN-3 and the canonical
// form also hold where a typed target cannot see them: inside values decoded into `any` and inside embedded raw
// values (a field whose type keeps its bytes, such as logs.RawCBOR).
func Unmarshal(data []byte, v any) error {
	if len(data) > MaxInput {
		return ErrTooLarge
	}
	if err := decMode.Unmarshal(data, v); err != nil {
		return fmt.Errorf("cbor: decode: %w", err)
	}
	if _, err := scan(data); err != nil {
		return err
	}
	re := bytes.NewBuffer(make([]byte, 0, len(data))) // the canonical form has the same length
	if err := encMode.MarshalToBuffer(v, re); err != nil {
		return fmt.Errorf("cbor: re-encode: %w", err)
	}
	if !bytes.Equal(re.Bytes(), data) {
		return ErrNotCanonical
	}
	return nil
}
