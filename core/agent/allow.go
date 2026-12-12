package agent

import (
	"net/url"
	"slices"
	"strings"

	"github.com/WayneNani/symbolon/core/items"
)

// Permits reports whether the allow rules of a secret permit a request (AG-16, PX-13): without rules every request;
// otherwise a rule must name the method (byte for byte) and its pattern must match the path. path is the request's
// escaped path exactly as it is sent upstream (url.URL.EscapedPath; empty is "/"). A path whose segments could be
// read differently by the API than by this check (an encoded "/" or "\", a ".." or "." segment, an empty segment
// other than a trailing slash, ";", "%" after decoding, control characters, invalid escapes) matches no rule.
func Permits(rules []items.AgentRule, method, path string) bool {
	if len(rules) == 0 {
		return true
	}
	segs, ok := pathSegments(path)
	if !ok {
		return false
	}
	for _, r := range rules {
		if !slices.Contains(r.Methods, method) {
			continue
		}
		if matchPattern(strings.Split(r.Path[1:], "/"), segs) {
			return true
		}
	}
	return false
}

// pathSegments splits an escaped request path into its decoded segments; ok is false for a path that matches no
// rule (see Permits).
func pathSegments(path string) ([]string, bool) {
	if path == "" {
		path = "/"
	}
	rest, ok := strings.CutPrefix(path, "/")
	if !ok {
		return nil, false
	}
	raw := strings.Split(rest, "/")
	out := make([]string, len(raw))
	for i, s := range raw {
		d, ok := decodeSegment(s)
		if !ok {
			return nil, false
		}
		if d == "" {
			if i != len(raw)-1 {
				return nil, false // "//": APIs and their routers disagree about empty segments
			}
		}
		out[i] = d
	}
	return out, true
}

// decodeSegment percent-decodes one path segment strictly (url.PathUnescape: an invalid escape is an error, "+"
// stays "+") and refuses what could change its meaning further on.
func decodeSegment(s string) (string, bool) {
	d, err := url.PathUnescape(s)
	if err != nil {
		return "", false
	}
	for _, c := range []byte(d) {
		if !segmentByte(c) {
			return "", false
		}
	}
	if d == "." {
		return "", false
	}
	if d == ".." {
		return "", false
	}
	return d, true
}

// segmentByte reports whether a decoded byte may appear in a path segment that a rule can match: not "/", "\", ";",
// "%" (a second decoding by the API), a control character or DEL.
func segmentByte(c byte) bool {
	if c < 0x20 {
		return false
	}
	if c == 0x7f {
		return false
	}
	return strings.IndexByte(`/\;%`, c) < 0
}

// matchPattern matches the segments of a valid pattern (items.ValidAgentPattern) against decoded request segments:
// "**" matches the rest (zero or more segments), "*" one non-empty segment, a literal itself byte for byte.
func matchPattern(pat, segs []string) bool {
	for _, p := range pat {
		if p == "**" {
			return true // only as the last segment (items.ValidAgentPattern)
		}
		if len(segs) == 0 {
			return false
		}
		if !matchSegment(p, segs[0]) {
			return false
		}
		segs = segs[1:]
	}
	return len(segs) == 0
}

// matchSegment matches one pattern segment other than "**" against one decoded request segment.
func matchSegment(p, s string) bool {
	if p == "*" {
		return s != ""
	}
	return p == s
}
