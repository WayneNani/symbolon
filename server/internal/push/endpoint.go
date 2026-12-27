// Package push sends the content-free pings of spec/17 (AP 3.8): the validation of subscription endpoints against
// the operator's push origins (NT-8), an HTTP client that reaches only public addresses (NT-17), and the notifier
// that claims pending subscriptions from the database and sends one encrypted ping of constant size to each (NT-15,
// NT-16).
//
// The server sends nothing unless the operator lists push origins (NT-19). A ping carries no information in clear: its
// plaintext is LABEL("push-sync") and a slot that holds zeros or the hint of an open agent request, which only the
// account's devices can open, encrypted to the subscription's keys (NT-4).
package push

import (
	"errors"
	"net/url"
	"slices"
	"strings"
)

// MaxEndpoint is the longest endpoint accepted (UnifiedPush AND_3: 1000 bytes).
const MaxEndpoint = 1000

// ErrEndpoint is returned for an endpoint that is not an https URL of one of the allowed origins (NT-8).
var ErrEndpoint = errors.New("push: endpoint not allowed")

// ErrOrigin is returned for a configured push origin that is not https://host[:port].
var ErrOrigin = errors.New("push: an origin must be https://host[:port] without path, query or user info")

// ParseOrigins parses the comma-separated list of SYMBOLON_PUSH_ORIGINS. Each entry must be an https origin
// without path, query, fragment or user info; the result is normalised (lower-case host, no default port) and free
// of duplicates. An empty list means push is off.
func ParseOrigins(s string) ([]string, error) {
	var out []string
	for f := range strings.SplitSeq(s, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		u, err := url.Parse(f)
		if err != nil {
			return nil, ErrOrigin
		}
		if !plainOrigin(u) {
			return nil, ErrOrigin
		}
		if u.Path != "" {
			return nil, ErrOrigin
		}
		if u.RawQuery != "" {
			return nil, ErrOrigin
		}
		o := origin(u)
		if !slices.Contains(out, o) {
			out = append(out, o)
		}
	}
	return out, nil
}

// CheckEndpoint accepts raw if it is an absolute https URL of at most MaxEndpoint bytes, without user info and
// fragment, whose origin is one of origins (NT-8). Path and query are the push service's business.
func CheckEndpoint(raw string, origins []string) error {
	_, err := parseEndpoint(raw, origins)
	return err
}

func parseEndpoint(raw string, origins []string) (*url.URL, error) {
	if len(raw) > MaxEndpoint {
		return nil, ErrEndpoint
	}
	if strings.ContainsRune(raw, '#') { // also an empty fragment
		return nil, ErrEndpoint
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, ErrEndpoint
	}
	if !plainOrigin(u) {
		return nil, ErrEndpoint
	}
	if !slices.Contains(origins, origin(u)) {
		return nil, ErrEndpoint
	}
	return u, nil
}

// plainOrigin reports whether u is an absolute https URL with a host and without user info, fragment or opaque part.
// Single-condition checks: each one rejects on its own (MC/DC by construction).
func plainOrigin(u *url.URL) bool {
	if u.Scheme != "https" {
		return false
	}
	if u.Opaque != "" {
		return false
	}
	if u.Hostname() == "" {
		return false
	}
	if u.User != nil {
		return false
	}
	if u.Fragment != "" {
		return false
	}
	return !strings.HasSuffix(u.Host, ":") // "https://host:" has an empty port
}

// origin returns scheme://host[:port] with a lower-case host and without the default port 443.
func origin(u *url.URL) string {
	host := strings.ToLower(u.Host)
	host = strings.TrimSuffix(host, ":443")
	return "https://" + host
}
