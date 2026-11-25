// Package icons holds the client-side and shared rules of website icons (spec/19, AP 3.11): the icon host of an
// item URL (IC-1, IC-2), the padded request and response of the icon service (IC-7, IC-9), the client's image check
// and the canonical PNG encoding (IC-10, IC-27), and the encrypted icon cache with the device's switch (IC-11).
// It is a strict package without I/O: the desktop app performs the request, the service (server/internal/icons)
// fetches and scales the images and uses the same host check and encoder.
//
// Errors: ErrRequest, ErrResponse, ErrImage, ErrOrigin, ErrInvalid. Messages never contain a host or a URL.
package icons

import (
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/WayneNani/symbolon/core/text"
)

// Limits of IC-1.
const (
	// MaxURL bounds an item URL before it is parsed.
	MaxURL = 4096
	// MaxHost is the longest icon host in bytes.
	MaxHost = 253
	// MaxLabel is the longest label in bytes.
	MaxLabel = 63
)

const (
	ldhChars    = "abcdefghijklmnopqrstuvwxyz0123456789-"
	letterChars = "abcdefghijklmnopqrstuvwxyz"
	aPrefix     = "xn--"
)

// internalTLDs are the special-use and private top-level names of IC-2: hosts under them never leave the device.
var internalTLDs = map[string]bool{
	"localhost": true, "local": true, "internal": true, "intranet": true, "lan": true, "home": true, "corp": true,
	"private": true, "arpa": true, "test": true, "example": true, "invalid": true, "onion": true, "alt": true,
}

// Host returns the icon host of an item URL (IC-1, IC-2), or false if the URL has none. Only the host leaves this
// function; scheme, port, path, query, fragment and user info are dropped.
func Host(raw string) (string, bool) {
	if len(raw) > MaxURL {
		return "", false
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	if !webScheme(u.Scheme) {
		return "", false
	}
	h := asciiHost(u.Hostname())
	return h, ValidHost(h)
}

func webScheme(s string) bool {
	if s == "https" {
		return true
	}
	return s == "http"
}

// asciiHost lower-cases h, drops one trailing dot and turns every non-ASCII label into its A-label (NFC, lower
// case, Punycode). Validation is left to ValidHost. h is bounded by MaxURL (Host checks the URL). NFC runs before
// lower-casing, which would replace invalid UTF-8; for invalid UTF-8 it returns "", which is no valid host.
func asciiHost(h string) string {
	h, _ = text.NFC(h)
	labels := strings.Split(strings.TrimSuffix(strings.ToLower(h), "."), ".")
	for i, l := range labels {
		labels[i] = aLabel(l)
	}
	return strings.Join(labels, ".")
}

// aLabel returns l unchanged if it is ASCII, else "xn--" and its Punycode encoding (RFC 3492).
func aLabel(l string) string {
	if isASCII(l) {
		return l
	}
	return aPrefix + punycode([]rune(l))
}

// isASCII reports whether s (valid UTF-8 after NFC) has only one-byte runes.
func isASCII(s string) bool { return utf8.RuneCountInString(s) == len(s) }

// ValidHost reports whether h is a valid icon host (IC-1) that is not internal (IC-2): at least two LDH labels of
// 1…63 bytes without a leading or trailing hyphen, at most 253 bytes, a TLD of letters or an A-label, and a TLD
// that is not special-use. The service applies the same check to every host it receives (IC-22).
func ValidHost(h string) bool {
	if len(h) > MaxHost {
		return false
	}
	labels := strings.Split(h, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if !validLabel(l) {
			return false
		}
	}
	tld := labels[len(labels)-1]
	if internalTLDs[tld] {
		return false
	}
	return validTLD(tld)
}

func validLabel(l string) bool {
	if l == "" {
		return false
	}
	if len(l) > MaxLabel {
		return false
	}
	if !only(l, ldhChars) {
		return false
	}
	if strings.HasPrefix(l, "-") {
		return false
	}
	return !strings.HasSuffix(l, "-")
}

// validTLD: letters only (no IPv4 literal in any notation ends in one), or an A-label (validLabel already refused
// "xn--" alone: it ends in a hyphen).
func validTLD(t string) bool {
	if only(t, letterChars) {
		return true
	}
	return strings.HasPrefix(t, aPrefix)
}

// only reports whether every byte of s is one of set.
func only(s, set string) bool {
	for i := range len(s) {
		if strings.IndexByte(set, s[i]) < 0 {
			return false
		}
	}
	return true
}

// Punycode parameters (RFC 3492 §5).
const (
	pBase        = 36
	pTMin        = 1
	pTMax        = 26
	pSkew        = 38
	pDamp        = 700
	pInitialBias = 72
	pInitialN    = 128
)

// punycode encodes a label that contains at least one non-ASCII rune (RFC 3492 §6.3). The label is bounded by
// MaxURL bytes, so the arithmetic cannot overflow an int.
func punycode(runes []rune) string {
	var out []byte
	for _, r := range runes {
		if r < utf8.RuneSelf {
			out = append(out, byte(r)) //nolint:gosec // G115: r < utf8.RuneSelf
		}
	}
	b := len(out)
	h := b
	if b > 0 {
		out = append(out, '-')
	}
	n, delta, bias := rune(pInitialN), 0, pInitialBias
	for h < len(runes) {
		m := nextRune(runes, n)
		delta += int(m-n) * (h + 1)
		n = m
		for _, r := range runes {
			if r < n {
				delta++
			}
			if r != n {
				continue
			}
			out = appendDelta(out, delta, bias)
			bias = adapt(delta, h+1, h == b)
			delta = 0
			h++
		}
		delta++
		n++
	}
	return string(out)
}

// nextRune returns the smallest rune of runes that is at least n (one exists while runes are left to encode).
func nextRune(runes []rune, n rune) rune {
	m := rune(utf8.MaxRune)
	for _, r := range runes {
		if r < n {
			continue
		}
		m = min(m, r)
	}
	return m
}

// appendDelta writes delta as a generalised variable-length integer (RFC 3492 §3.3).
func appendDelta(out []byte, q, bias int) []byte {
	for k := pBase; ; k += pBase {
		t := min(max(k-bias, pTMin), pTMax)
		if q < t {
			break
		}
		out = append(out, digit(t+(q-t)%(pBase-t)))
		q = (q - t) / (pBase - t)
	}
	return append(out, digit(q))
}

func digit(d int) byte {
	if d < 26 {
		return byte('a' + d) //nolint:gosec // G115: 0 <= d < 26
	}
	return byte('0' + d - 26) //nolint:gosec // G115: 26 <= d < 36
}

// adapt is the bias adaptation of RFC 3492 §6.1.
func adapt(delta, points int, first bool) int {
	if first {
		delta /= pDamp
	} else {
		delta /= 2
	}
	delta += delta / points
	k := 0
	for delta > ((pBase-pTMin)*pTMax)/2 {
		delta /= pBase - pTMin
		k += pBase
	}
	return k + (pBase-pTMin+1)*delta/(delta+pSkew)
}
