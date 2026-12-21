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

// ErrJSON is the cause of a document that is not strict JSON (wrapped by the callers into their own error).
const ErrJSON Error = "oidc: not strict JSON"

// NameRule decides about the member names of a JSON document (CheckJSON): ok false rejects the document; below is
// the rule for the member's value and everything in it (nil: any names). Elements of an array get the array's rule.
type NameRule func(name string) (ok bool, below NameRule)

// CheckJSON walks a JSON document and rejects duplicate member names (exact, and equal under the case folding of
// encoding/json, which matches names case-insensitively), nesting deeper than 16 levels, trailing data and member
// names the rule refuses (nil: no rule). The JSON readers of internal/broker (22 §4, its policy and requests) use it
// too, so that both verifiers share one strict reader (OI-254).
func CheckJSON(b []byte, rule NameRule) error {
	d := json.NewDecoder(bytes.NewReader(b))
	if err := walk(d, 0, rule); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return ErrJSON
	}
	return nil
}

func walk(d *json.Decoder, depth int, rule NameRule) error {
	if depth > maxDepth {
		return ErrJSON
	}
	t, err := d.Token()
	if err != nil {
		return ErrJSON
	}
	switch t {
	case json.Delim('{'):
		return walkObject(d, depth, rule)
	case json.Delim('['):
		for d.More() {
			if err := walk(d, depth+1, rule); err != nil {
				return err
			}
		}
		_, _ = d.Token() // the closing bracket (the decoder checked the structure)
	}
	return nil
}

func walkObject(d *json.Decoder, depth int, rule NameRule) error {
	seen := map[string]bool{}
	for d.More() {
		t, _ := d.Token() // inside an object the decoder yields a string key; More excluded the end
		k, _ := t.(string)
		f := strings.ToUpper(strings.ToLower(k)) // the folding of encoding/json: ſ is S, ı is I
		if seen[f] {
			return ErrJSON
		}
		seen[f] = true
		below, err := applyRule(rule, k)
		if err != nil {
			return err
		}
		if err := walk(d, depth+1, below); err != nil {
			return err
		}
	}
	_, _ = d.Token() // the closing brace
	return nil
}

// applyRule returns the rule below a member name, or ErrJSON if the rule refuses the name.
func applyRule(rule NameRule, name string) (NameRule, error) {
	if rule == nil {
		return nil, nil
	}
	ok, below := rule(name)
	if !ok {
		return nil, ErrJSON
	}
	return below, nil
}

// JSONObject decodes a strict JSON object (CheckJSON without a name rule) into its members.
func JSONObject(b []byte) (map[string]json.RawMessage, error) {
	if err := CheckJSON(b, nil); err != nil {
		return nil, err
	}
	var m map[string]json.RawMessage
	_ = json.Unmarshal(b, &m) // a valid document that is not an object (or null) leaves m nil
	if m == nil {
		return nil, ErrJSON
	}
	return m, nil
}

// JSONString decodes a JSON string of a document CheckJSON accepted; ok is false for anything else, an absent member
// included.
func JSONString(raw json.RawMessage) (string, bool) {
	if !bytes.HasPrefix(raw, []byte(`"`)) {
		return "", false
	}
	var s string
	_ = json.Unmarshal(raw, &s) // raw is a member of a document checkJSON accepted: a valid JSON string
	return s, true
}

// JSONInteger decodes a non-negative JSON integer of at most 16 digits (no sign, fraction or exponent).
func JSONInteger(raw json.RawMessage) (uint64, bool) {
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
		s, ok := JSONString(r)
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
