package agentproxy

import (
	"bytes"
	"io"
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
