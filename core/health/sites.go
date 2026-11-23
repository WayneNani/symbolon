package health

import (
	_ "embed" // the site list is compiled in (HE-31)
	"encoding/hex"
	"strings"

	"github.com/WayneNani/symbolon/core/crypto"
)

// Site list of spec 10 §7 (HE-28…HE-32).

// Flags say what a site offers.
type Flags uint8

// Site flags.
const (
	FlagPasskey Flags = 1 << iota
	FlagTOTP
)

// List limits (HE-30).
const (
	MaxSitesBytes = 4 << 20
	MaxSites      = 200_000
	maxDomain     = 253
	maxLabel      = 63
)

// sitesData is the shipped list and sitesPin its SHA-256 (HE-31). A change of the file needs a new pin.
//
//go:embed sites.txt
var sitesData []byte

const sitesPin = "fe5904c3ff2620e72b8dc57e1238a141fa193191dad56f895618178eb48c4aa4"

// Sites is a parsed site list.
type Sites struct {
	m map[string]Flags
}

// Embedded returns the shipped site list after checking its pinned hash (HE-31).
func Embedded() (*Sites, error) { return loadSites(sitesData, sitesPin) }

// loadSites checks data against a hex SHA-256 pin and parses it.
func loadSites(data []byte, pin string) (*Sites, error) {
	h := crypto.Hash(data)
	if hex.EncodeToString(h[:]) != pin {
		return nil, ErrSites
	}
	return ParseSites(data)
}

// ParseSites parses a site list strictly (HE-30): any violation rejects the whole list with ErrSites.
func ParseSites(data []byte) (*Sites, error) {
	if len(data) > MaxSitesBytes {
		return nil, ErrSites
	}
	for _, b := range data {
		if !listByte(b) {
			return nil, ErrSites
		}
	}
	s := &Sites{m: map[string]Flags{}}
	prev := ""
	for line := range strings.SplitSeq(string(data), "\n") {
		if comment(line) {
			continue
		}
		domain, f, _ := strings.Cut(line, " ")
		flags := siteFlags[f]
		if flags == 0 {
			return nil, ErrSites
		}
		if !domainOK(domain) {
			return nil, ErrSites
		}
		if domain <= prev {
			return nil, ErrSites
		}
		if len(s.m) == MaxSites {
			return nil, ErrSites
		}
		s.m[domain] = flags
		prev = domain
	}
	return s, nil
}

// listByte reports whether b may appear in a list: printable ASCII or LF.
func listByte(b byte) bool {
	if b == '\n' {
		return true
	}
	return between(b, ' ', '~')
}

// comment reports whether a line is empty or a comment.
func comment(line string) bool {
	if line == "" {
		return true
	}
	return line[0] == '#'
}

// siteFlags are the allowed flag texts; any other text has no flags and is rejected.
var siteFlags = map[string]Flags{"passkey": FlagPasskey, "totp": FlagTOTP, "passkey,totp": FlagPasskey | FlagTOTP}

// domainOK checks a list domain: at least 2 labels of 1…63 characters a-z0-9- without leading or trailing hyphen,
// at most 253 bytes (hence at most 127 labels), and a top-level label that is not all digits (so that IP literals
// never match, HE-29).
func domainOK(d string) bool {
	if len(d) > maxDomain {
		return false
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if !labelOK(l) {
			return false
		}
	}
	return !allDigits(labels[len(labels)-1])
}

// labelOK checks one label.
func labelOK(l string) bool {
	if l == "" {
		return false
	}
	if len(l) > maxLabel {
		return false
	}
	if strings.HasPrefix(l, "-") {
		return false
	}
	if strings.HasSuffix(l, "-") {
		return false
	}
	for i := range len(l) {
		if !ldh(l[i]) {
			return false
		}
	}
	return true
}

// ldh reports whether b is a lower-case letter, a digit or a hyphen.
func ldh(b byte) bool {
	if between(b, 'a', 'z') {
		return true
	}
	if between(b, '0', '9') {
		return true
	}
	return b == '-'
}

func allDigits(s string) bool {
	for i := range len(s) {
		if !between(s[i], '0', '9') {
			return false
		}
	}
	return true
}

// Len returns the number of sites.
func (s *Sites) Len() int { return len(s.m) }

// Lookup returns the flags of the site a URL names (HE-29): the host and its parent domains, longest first.
func (s *Sites) Lookup(url string) Flags {
	host := hostOf(url)
	for {
		if f, ok := s.m[host]; ok {
			return f
		}
		_, parent, ok := strings.Cut(host, ".")
		if !ok {
			return 0
		}
		host = parent
	}
}

// hostOf extracts the lower-cased host of a URL or a bare host name (HE-29).
func hostOf(url string) string {
	if _, rest, ok := strings.Cut(url, "://"); ok {
		url = rest
	}
	if i := strings.IndexAny(url, "/?#"); i >= 0 {
		url = url[:i]
	}
	url = url[strings.LastIndexByte(url, '@')+1:] // user info up to the last '@' (none: from 0)
	if i := strings.LastIndexByte(url, ':'); i >= 0 {
		url = url[:i]
	}
	return strings.TrimSuffix(strings.ToLower(url), ".")
}
