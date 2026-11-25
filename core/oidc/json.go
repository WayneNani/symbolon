package oidc

import (
	"bytes"
	"encoding/json"
	"io"
	"strconv"
	"strings"
)

// maxDepth bounds the nesting of every JSON document read here.
const maxDepth = 16

// maxDigits bounds a JSON integer (16 digits always fit an int64).
const maxDigits = 16

// b64url is the alphabet of unpadded base64url.
const b64url = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

// errJSON is the cause of a document that is not strict JSON (wrapped by the callers into their own error).
const errJSON Error = "oidc: not strict JSON"

// checkJSON walks a JSON document and rejects duplicate member names (exact, and equal under case folding, because
// encoding/json matches names case-insensitively), nesting deeper than maxDepth and trailing data.
func checkJSON(b []byte) error {
	d := json.NewDecoder(bytes.NewReader(b))
	if err := walk(d, 0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errJSON
	}
	return nil
}

func walk(d *json.Decoder, depth int) error {
	if depth > maxDepth {
		return errJSON
	}
	t, err := d.Token()
	if err != nil {
		return errJSON
	}
	switch t {
	case json.Delim('{'):
		return walkObject(d, depth)
	case json.Delim('['):
		for d.More() {
			if err := walk(d, depth+1); err != nil {
				return err
			}
		}
		_, _ = d.Token() // the closing bracket (the decoder checked the structure)
	}
	return nil
}

func walkObject(d *json.Decoder, depth int) error {
	seen := map[string]bool{}
	for d.More() {
		t, _ := d.Token() // inside an object the decoder yields a string key; More excluded the end
		k, _ := t.(string)
		f := strings.ToLower(k)
		if seen[f] {
			return errJSON
		}
		seen[f] = true
		if err := walk(d, depth+1); err != nil {
			return err
		}
	}
	_, _ = d.Token() // the closing brace
	return nil
}

// object decodes a strict JSON object into its members.
func object(b []byte) (map[string]json.RawMessage, error) {
	if err := checkJSON(b); err != nil {
		return nil, err
	}
	var m map[string]json.RawMessage
	_ = json.Unmarshal(b, &m) // a valid document that is not an object (or null) leaves m nil
	if m == nil {
		return nil, errJSON
	}
	return m, nil
}

// str decodes a JSON string; ok is false for anything else, an absent member included.
func str(raw json.RawMessage) (string, bool) {
	if !bytes.HasPrefix(raw, []byte(`"`)) {
		return "", false
	}
	var s string
	_ = json.Unmarshal(raw, &s) // raw is a member of a document checkJSON accepted: a valid JSON string
	return s, true
}

// integer decodes a non-negative JSON integer of at most 16 digits (no sign, fraction or exponent).
func integer(raw json.RawMessage) (uint64, bool) {
	s := string(raw)
	if !inAlphabet(s, "0123456789") {
		return 0, false
	}
	if len(s) > maxDigits {
		return 0, false
	}
	n, _ := strconv.ParseUint(s, 10, 64) // 16 digits always fit
	return n, true
}

// stringList decodes a JSON array of strings of at most limit elements; ok is false for anything else.
func stringList(raw json.RawMessage, limit int) ([]string, bool) {
	var list []json.RawMessage
	if !bytes.HasPrefix(raw, []byte(`[`)) {
		return nil, false
	}
	_ = json.Unmarshal(raw, &list) // a valid JSON array
	if len(list) > limit {
		return nil, false
	}
	out := make([]string, 0, len(list))
	for _, r := range list {
		s, ok := str(r)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

// inAlphabet reports whether s is non-empty and every byte of it is in alphabet.
func inAlphabet(s, alphabet string) bool {
	if s == "" {
		return false
	}
	for _, c := range []byte(s) {
		if strings.IndexByte(alphabet, c) < 0 {
			return false
		}
	}
	return true
}
