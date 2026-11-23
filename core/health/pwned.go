package health

import (
	"context"
	"strings"

	"github.com/WayneNani/symbolon/core/crypto"
)

// Breach check with the Pwned Passwords range API (spec 10 §5). The request itself is made by a Fetcher outside
// this package (the CLI's client with its host allow-list, HE-16, HE-17); this package only computes the prefixes,
// parses the responses and keeps the cache.

// Response limits (HE-18…HE-20).
const (
	MaxRangeBytes   = 1 << 20
	MaxRangeEntries = 16384
	// PrefixSize is the number of hex digits sent to the range service (HE-15).
	PrefixSize     = 5
	suffixSize     = crypto.PwnedDigestSize - PrefixSize
	maxCountDigits = 10
)

// Fetcher fetches the range response for a 5-digit upper-case hex prefix (HE-16). Implementations send nothing but
// the prefix and must bound the body to MaxRangeBytes; ParseRange checks it again.
type Fetcher interface {
	Range(ctx context.Context, prefix string) ([]byte, error)
}

// Range is a parsed range response: suffix → count.
type Range struct {
	counts map[string]uint64
}

// Count returns the count of a 35-digit suffix, 0 if the response does not list it (HE-21).
func (r *Range) Count(suffix string) uint64 { return r.counts[suffix] }

// ParseRange parses a range response strictly (HE-19, HE-20): lines "S:C" separated by CRLF or LF with S 35
// upper-case hex digits and C 1…10 decimal digits, at most MaxRangeEntries lines, no suffix twice, at least one
// line. Anything else is ErrRange; sizes are checked before allocation.
func ParseRange(body []byte) (*Range, error) {
	if len(body) > MaxRangeBytes {
		return nil, ErrRange
	}
	text := strings.TrimSuffix(string(body), "\n") // an empty body becomes one empty line, which is invalid
	n := strings.Count(text, "\n") + 1
	if n > MaxRangeEntries {
		return nil, ErrRange
	}
	r := &Range{counts: make(map[string]uint64, n)}
	for line := range strings.SplitSeq(text, "\n") {
		s, c, ok := rangeLine(strings.TrimSuffix(line, "\r"))
		if !ok {
			return nil, ErrRange
		}
		if _, dup := r.counts[s]; dup {
			return nil, ErrRange
		}
		r.counts[s] = c
	}
	return r, nil
}

// rangeLine parses one "S:C" line.
func rangeLine(line string) (string, uint64, bool) {
	s, c, _ := strings.Cut(line, ":") // without a colon the count is empty, which parseCount rejects
	if !isSuffix(s) {
		return "", 0, false
	}
	n, ok := parseCount(c)
	return s, n, ok
}

// isSuffix reports whether s is 35 upper-case hex digits.
func isSuffix(s string) bool {
	if len(s) != suffixSize {
		return false
	}
	for i := range len(s) {
		if !upperHex(s[i]) {
			return false
		}
	}
	return true
}

func upperHex(b byte) bool {
	if between(b, '0', '9') {
		return true
	}
	return between(b, 'A', 'F')
}

// parseCount parses 1…10 decimal digits.
func parseCount(c string) (uint64, bool) {
	if c == "" {
		return 0, false
	}
	if len(c) > maxCountDigits {
		return 0, false
	}
	var n uint64
	for i := range len(c) {
		if !between(c[i], '0', '9') {
			return 0, false
		}
		n = n*10 + uint64(c[i]-'0')
	}
	return n, true
}
