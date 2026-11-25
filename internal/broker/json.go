package broker

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

// maxJSONDepth bounds the nesting of every JSON document the broker reads.
const maxJSONDepth = 16

// errJSON is the cause of a document that is not strict JSON (wrapped into the caller's error).
var errJSON = errors.New("not strict JSON")

// checkJSON walks a JSON document and rejects duplicate member names (exact, and also equal under case folding,
// because encoding/json matches struct fields case-insensitively), nesting deeper than maxJSONDepth and trailing
// data. With lower, every member name must also consist of [a-z0-9_] only.
func checkJSON(b []byte, lower bool) error {
	d := json.NewDecoder(bytes.NewReader(b))
	if err := walkJSON(d, 0, lower); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errJSON
	}
	return nil
}

func walkJSON(d *json.Decoder, depth int, lower bool) error {
	if depth > maxJSONDepth {
		return errJSON
	}
	t, err := d.Token()
	if err != nil {
		return errJSON
	}
	switch t {
	case json.Delim('{'):
		return walkObject(d, depth, lower)
	case json.Delim('['):
		for d.More() {
			if err := walkJSON(d, depth+1, lower); err != nil {
				return err
			}
		}
		_, _ = d.Token() // the closing bracket (the decoder checked the structure)
	}
	return nil
}

func walkObject(d *json.Decoder, depth int, lower bool) error {
	seen := map[string]bool{}
	for d.More() {
		t, _ := d.Token() // inside an object the decoder yields a string key or an error, which More excluded
		k, _ := t.(string)
		if seen[strings.ToLower(k)] {
			return errJSON
		}
		seen[strings.ToLower(k)] = true
		if lower {
			if !lowerName(k) {
				return errJSON
			}
		}
		// An inline JWK set (BR-21) keeps the member names of RFC 7517 ("x5t#S256").
		if err := walkJSON(d, depth+1, lower && k != "jwks"); err != nil {
			return err
		}
	}
	_, _ = d.Token() // the closing brace
	return nil
}

// Alphabets of names (single-condition checks, docs/engineering.md testing standard 5).
const (
	lowerAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789_"
	upperAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"
)

// lowerName reports whether k is non-empty and consists of [a-z0-9_].
func lowerName(k string) bool {
	return inAlphabet(k, lowerAlphabet)
}

// inAlphabet reports whether s is non-empty and every byte of it is in alphabet.
func inAlphabet(s, alphabet string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if strings.IndexByte(alphabet, s[i]) < 0 {
			return false
		}
	}
	return true
}

// decodeStrict decodes a document that passed checkJSON with lower-case member names into v, rejecting unknown
// fields.
func decodeStrict(b []byte, v any) error {
	if err := checkJSON(b, true); err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return errJSON
	}
	return nil
}

// decodeObject decodes a JSON object (strict: checkJSON) into its members.
func decodeObject(b []byte) (map[string]json.RawMessage, error) {
	if err := checkJSON(b, false); err != nil {
		return nil, err
	}
	var m map[string]json.RawMessage
	_ = json.Unmarshal(b, &m) // a valid document that is not an object (or null) leaves m nil
	if m == nil {
		return nil, errJSON
	}
	return m, nil
}
