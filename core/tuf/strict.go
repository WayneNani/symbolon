package tuf

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
)

// maxJSONDepth bounds the nesting of a document read here (metadata, SHA256SUMS.sigs, the credentials file of
// core/tufpq); the deepest, targets, nests 5 levels.
const maxJSONDepth = 16

// DecodeStrict decodes the JSON document b into v strictly (UP-3): no unknown fields, no trailing data, and no
// member name twice in an object, exactly or under case folding (encoding/json matches field names
// case-insensitively and keeps the last of equal names, so "Nonce" after "nonce" would replace it).
func DecodeStrict(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	if walkJSON(d, 0) != nil {
		return ErrFormat
	}
	if _, err := d.Token(); err != io.EOF {
		return ErrFormat
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(v) != nil {
		return ErrFormat
	}
	return nil
}

// walkJSON reads one value and refuses repeated member names and nesting deeper than maxJSONDepth.
func walkJSON(d *json.Decoder, depth int) error {
	if depth > maxJSONDepth {
		return ErrFormat
	}
	t, err := d.Token()
	if err != nil {
		return ErrFormat
	}
	switch t {
	case json.Delim('{'):
		var seen []string
		for d.More() {
			t, _ := d.Token() // inside an object the decoder yields a string name; More excluded the end
			name, _ := t.(string)
			for _, s := range seen {
				if strings.EqualFold(s, name) {
					return ErrFormat
				}
			}
			seen = append(seen, name)
			if err := walkJSON(d, depth+1); err != nil {
				return err
			}
		}
		_, _ = d.Token() // the closing brace (the decoder checked the structure)
	case json.Delim('['):
		for d.More() {
			if err := walkJSON(d, depth+1); err != nil {
				return err
			}
		}
		_, _ = d.Token() // the closing bracket
	}
	return nil
}
