// Package cbor provides the strict, deterministic CBOR encoding used for every structure that Symbolon signs,
// hashes or binds as AEAD associated data (spec/README.md, "Conventions"; spec/01-primitives.md §6).
//
// Encoding follows RFC 8949 §4.2.1 (core deterministic encoding). Decoding is strict: indefinite lengths, tags,
// duplicate map keys, unknown struct fields, invalid UTF-8, NaN/Inf and oversized inputs are rejected, and the
// input must be byte-for-byte identical to its own canonical re-encoding.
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
	encMode fx.EncMode
	decMode fx.DecMode
)

func init() {
	eo := fx.CoreDetEncOptions()
	eo.Time = fx.TimeUnix
	eo.NaNConvert = fx.NaNConvertReject
	eo.InfConvert = fx.InfConvertReject
	eo.IndefLength = fx.IndefLengthForbidden
	eo.TagsMd = fx.TagsForbidden
	encMode = must(eo.EncMode())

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

// Unmarshal strictly decodes data into v and verifies that data is the canonical encoding of the decoded value.
// v must be a non-nil pointer. On error, v may be partially written and must not be used.
func Unmarshal(data []byte, v any) error {
	if len(data) > MaxInput {
		return ErrTooLarge
	}
	if err := decMode.Unmarshal(data, v); err != nil {
		return fmt.Errorf("cbor: decode: %w", err)
	}
	re, err := encMode.Marshal(v)
	if err != nil {
		return fmt.Errorf("cbor: re-encode: %w", err)
	}
	if !bytes.Equal(re, data) {
		return ErrNotCanonical
	}
	return nil
}
