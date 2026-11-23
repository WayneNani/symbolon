// Package browserext is the protocol of the browser extension's channel to the desktop app (spec 14): the outer
// messages of native messaging and the socket (§5), the inner requests and answers (§6), the pairing (§3) and the
// sessions with their counters (§4) on top of core/crypto, the callers of the host (BX-3) and the rate limits
// (BX-17). It is a strict package without I/O: the host (internal/nmhost), the app (internal/vaultapp) and the
// harness use it.
//
// Errors: ErrMessage (a message outside the schema or its limits), ErrCaller, ErrCommit, ErrBox, ErrCounter.
package browserext

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Error is the type of the sentinel errors of this package. Messages never contain message content.
type Error string

// Error implements the error interface.
func (e Error) Error() string { return string(e) }

// Errors of this package.
const (
	// ErrMessage reports a message that is not valid JSON of the schema (§5, §6) or exceeds a limit.
	ErrMessage Error = "browserext: invalid message"
	// ErrCaller reports a caller outside BX-3.
	ErrCaller Error = "browserext: invalid caller"
	// ErrCommit reports a pairing reveal that does not open the commitment (BX-10).
	ErrCommit Error = "browserext: commitment does not open"
	// ErrBox reports a session box that does not open (BX-14).
	ErrBox Error = "browserext: box does not open"
	// ErrCounter reports a request or answer out of order (BX-15).
	ErrCounter Error = "browserext: counter out of order"
	// ErrPairing reports a pairing that cannot complete: a wrong code, a confirmation that does not verify.
	ErrPairing Error = "browserext: pairing failed"
)

// maxSafe is the largest integer of the protocol (2^53 - 1, exact in JavaScript).
const maxSafe = 1<<53 - 1

// object is a parsed flat JSON object: every value is a string or a non-negative integer.
type object map[string]any

// parseObject parses one flat JSON object of at most max bytes: valid UTF-8, no duplicate keys, values only
// strings and integers 0…2^53−1 without sign, fraction, exponent or leading zero, nothing after it.
func parseObject(b []byte, max int) (object, error) {
	if len(b) > max {
		return nil, ErrMessage
	}
	if !utf8.Valid(b) {
		return nil, ErrMessage
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if tok, _ := dec.Token(); tok != json.Delim('{') {
		return nil, ErrMessage
	}
	o := object{}
	for dec.More() {
		if err := readMember(dec, o); err != nil {
			return nil, err
		}
	}
	// The closing brace. Anything else after the members is a syntax error or an unexpected end, which the
	// decoder reports again on the next call, so the end check below rejects it as well.
	_, _ = dec.Token()
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, ErrMessage // trailing data or a broken tail
	}
	return o, nil
}

// readMember reads one key and its value into o. A decoder error yields a nil token, which is neither a key nor
// a value.
func readMember(dec *json.Decoder, o object) error {
	tok, _ := dec.Token()
	key, _ := tok.(string) // an error repeats at the value, which is then nil
	tok, _ = dec.Token()
	if _, dup := o[key]; dup {
		return ErrMessage
	}
	switch v := tok.(type) {
	case string:
		o[key] = v
	case json.Number:
		n, err := parseInt(string(v))
		if err != nil {
			return err
		}
		o[key] = n
	default:
		return ErrMessage // objects, arrays, booleans and null
	}
	return nil
}

// parseInt accepts the decimal digits of an integer 0…2^53−1: ParseUint refuses a sign, a fraction, an exponent
// and an overflow, the decoder already refused leading zeros.
func parseInt(s string) (uint64, error) {
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, ErrMessage
	}
	if n > maxSafe {
		return 0, ErrMessage
	}
	return n, nil
}

// exact checks that o has exactly the keys of want: all of them, and no more keys than that.
func (o object) exact(want ...string) error {
	for _, k := range want {
		if _, ok := o[k]; !ok {
			return ErrMessage
		}
	}
	for k := range o {
		if !slices.Contains(want, k) {
			return ErrMessage
		}
	}
	return nil
}

// str returns the string value of k with a length of min…max bytes.
func (o object) str(k string, min, max int) (string, error) {
	s, ok := o[k].(string)
	if !ok {
		return "", ErrMessage
	}
	if len(s) < min {
		return "", ErrMessage
	}
	if len(s) > max {
		return "", ErrMessage
	}
	return s, nil
}

// num returns the integer value of k within min…max.
func (o object) num(k string, min, max uint64) (uint64, error) {
	n, ok := o[k].(uint64)
	if !ok {
		return 0, ErrMessage
	}
	if n < min {
		return 0, ErrMessage
	}
	if n > max {
		return 0, ErrMessage
	}
	return n, nil
}

// bytesOf returns the base64url value of k (no padding, canonical) with a length of min…max bytes.
func (o object) bytesOf(k string, min, max int) ([]byte, error) {
	s, err := o.str(k, 0, base64.RawURLEncoding.EncodedLen(max))
	if err != nil {
		return nil, err
	}
	if strings.Trim(s, b64chars) != "" {
		return nil, ErrMessage // the decoder would skip \r and \n
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, ErrMessage
	}
	if len(b) < min {
		return nil, ErrMessage
	}
	return b, nil
}

const b64chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

// b64 encodes bytes for a message.
func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// marshal encodes a message struct; the types of this package (strings, integers, booleans, slices of them)
// always encode.
func marshal(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}
