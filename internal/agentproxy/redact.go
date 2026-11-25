package agentproxy

import (
	"bytes"
	"cmp"
	"encoding/json"
	"io"
	"slices"
	"strings"
)

// redactor writes to w with every occurrence of a value replaced by its placeholder (spec/23 PX-8). It keeps at
// most the longest value minus one byte back, so a value split across two writes is still found. Close writes the
// rest.
type redactor struct {
	w      io.Writer
	values [][]byte
	repl   [][]byte
	max    int
	tail   []byte
}

// newRedactor returns a redactor of values (non-empty) to their replacements.
func newRedactor(w io.Writer, values, repl [][]byte) *redactor {
	m := 0
	for _, v := range values {
		m = max(m, len(v))
	}
	return &redactor{w: w, values: values, repl: repl, max: m}
}

// Write implements io.Writer; it reports len(p) once the redacted bytes that can be decided are written.
func (r *redactor) Write(p []byte) (int, error) {
	buf := append(r.tail, p...)
	out, rest := r.scan(buf)
	r.tail = append([]byte(nil), rest...)
	if _, err := r.w.Write(out); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Close writes the bytes kept back (they cannot start a full value any more).
func (r *redactor) Close() error {
	_, err := r.w.Write(r.tail)
	r.tail = nil
	return err
}

// scan returns the redacted output of buf and the suffix that could still be the start of a value.
func (r *redactor) scan(buf []byte) ([]byte, []byte) {
	var out []byte
	i := 0
	for i < len(buf) {
		if n, ok := r.match(buf[i:]); ok {
			out = append(out, r.repl[n]...)
			i += len(r.values[n])
			continue
		}
		if r.partial(buf[i:]) {
			return out, buf[i:]
		}
		out = append(out, buf[i])
		i++
	}
	return out, nil
}

// match returns the index of a value that b starts with.
func (r *redactor) match(b []byte) (int, bool) {
	for n, v := range r.values {
		if bytes.HasPrefix(b, v) {
			return n, true
		}
	}
	return 0, false
}

// partial reports whether b (shorter than the longest value) is a proper prefix of a value.
func (r *redactor) partial(b []byte) bool {
	if len(b) >= r.max {
		return false
	}
	for _, v := range r.values {
		if bytes.HasPrefix(v, b) {
			return true
		}
	}
	return false
}

// redactString replaces every value in s by its placeholder.
func redactString(s string, values, repl [][]byte) string {
	b := []byte(s)
	for n, v := range values {
		b = bytes.ReplaceAll(b, v, repl[n])
	}
	return string(b)
}

// redactions collects what PX-8 replaces in a response: each injected value, each injected header value as a whole
// and the re-encoded Basic credentials, each also in the JSON-escaped forms of common encoders, by the form the agent
// sent (the placeholder in place of the value).
type redactions struct {
	values, repl [][]byte
}

// add adds an injected form and its replacement, with their JSON escapes; nothing if the two are equal (no value
// injected) or the form is empty.
func (r *redactions) add(injected, orig string) {
	if injected == orig {
		return
	}
	if injected == "" {
		return
	}
	in, or := jsonForms(injected), jsonForms(orig)
	for i, f := range in {
		r.values, r.repl = append(r.values, []byte(f)), append(r.repl, []byte(or[i]))
	}
}

// addBasic adds the base64 credentials of an injected Basic authorization value (an API that echoes them encoded).
func (r *redactions) addBasic(injected, orig string) {
	in, ok := basicEncoded(injected)
	if !ok {
		return
	}
	or, ok := basicEncoded(orig)
	if !ok {
		return
	}
	r.add(in, or)
}

// sorted returns the forms longest first, so that a whole header value is replaced before the value inside it.
func (r *redactions) sorted() ([][]byte, [][]byte) {
	idx := make([]int, len(r.values))
	for i := range idx {
		idx[i] = i
	}
	slices.SortStableFunc(idx, func(a, b int) int { return cmp.Compare(len(r.values[b]), len(r.values[a])) })
	values, repl := make([][]byte, len(idx)), make([][]byte, len(idx))
	for n, i := range idx {
		values[n], repl[n] = r.values[i], r.repl[i]
	}
	return values, repl
}

// jsonForms returns s, its JSON string escape without and with HTML escaping (encoding/json's default) and the
// escape with "/" as "\/" (PHP's default). Forms equal to an earlier one are kept: callers pair them by index.
func jsonForms(s string) []string {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s) // a string always encodes
	plain := strings.TrimSuffix(b.String(), "\n")
	plain = plain[1 : len(plain)-1]
	html, _ := json.Marshal(s) // a string always marshals
	return []string{s, plain, string(html[1 : len(html)-1]), strings.ReplaceAll(plain, "/", `\/`)}
}

// basicEncoded returns the base64 part of a Basic authorization value.
func basicEncoded(v string) (string, bool) {
	scheme, enc, ok := strings.Cut(v, " ")
	if !ok {
		return "", false
	}
	if !strings.EqualFold(scheme, "Basic") {
		return "", false
	}
	return strings.TrimSpace(enc), true
}
