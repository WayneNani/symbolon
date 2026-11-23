// Package autofill matches item URLs against the app or web page that asks for a login (spec 04 §1.2, AF-1…AF-7).
// The matching is exact: a web target matches only URLs of the same host, port and a compatible scheme, an app
// target only URLs androidapp://<id> of the same id. It is a strict package without I/O; the platform layer decides
// which target a request has (AF-2) and the app checks the item type and trash state (AF-5).
//
// Errors: Web and App return ErrTarget.
package autofill

import (
	"net/url"
	"strings"
)

// Error is the type of the sentinel errors of this package. Messages never contain the target or a URL.
type Error string

// Error implements the error interface.
func (e Error) Error() string { return string(e) }

// ErrTarget reports a target outside AF-1.
const ErrTarget Error = "autofill: invalid target"

// Limits of AF-1.
const (
	MaxHost  = 253
	MaxLabel = 63
	MaxApp   = 255
)

// Characters of AF-1: host labels (after lowercasing) and application id segments.
const (
	hostChars = "abcdefghijklmnopqrstuvwxyz0123456789-"
	appChars  = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"
)

// appScheme is the URL scheme that names an Android app in an item (AF-4).
const appScheme = "androidapp"

// defaultPorts are written as an absent port (AF-3).
var defaultPorts = map[string]string{"https": "443", "http": "80"}

// Target is a validated target of a request: a web origin or an app id (AF-1). The zero value matches nothing.
type Target struct {
	app    string
	scheme string
	host   string
	port   string
}

// Web returns the web target of an origin scheme://host[:port] (AF-1).
func Web(origin string) (Target, error) {
	u, err := url.Parse(origin)
	if err != nil {
		return Target{}, ErrTarget
	}
	if !webScheme(u.Scheme) {
		return Target{}, ErrTarget
	}
	if u.User != nil {
		return Target{}, ErrTarget
	}
	if u.Path != "" {
		return Target{}, ErrTarget
	}
	if u.RawQuery != "" {
		return Target{}, ErrTarget
	}
	if u.ForceQuery {
		return Target{}, ErrTarget
	}
	if u.Fragment != "" {
		return Target{}, ErrTarget
	}
	host := normHost(u.Hostname())
	if host == "" {
		return Target{}, ErrTarget
	}
	port, ok := normPort(u.Scheme, u.Port())
	if !ok {
		return Target{}, ErrTarget
	}
	return Target{scheme: u.Scheme, host: host, port: port}, nil
}

// App returns the app target of an application id (AF-1).
func App(id string) (Target, error) {
	if !validApp(id) {
		return Target{}, ErrTarget
	}
	return Target{app: id}, nil
}

// IsWeb reports whether t is a web target.
func (t Target) IsWeb() bool { return t.host != "" }

// Host returns the normalised host of a web target ("" for an app target).
func (t Target) Host() string { return t.host }

// AppID returns the id of an app target ("" for a web target).
func (t Target) AppID() string { return t.app }

// MatchesAny reports whether any of urls matches t.
func (t Target) MatchesAny(urls []string) bool {
	for _, raw := range urls {
		if t.Matches(raw) {
			return true
		}
	}
	return false
}

// Matches reports whether the item URL raw matches t (AF-3, AF-4). The zero target matches nothing: its empty
// host equals no valid host.
func (t Target) Matches(raw string) bool {
	if t.app != "" {
		return t.matchesApp(raw)
	}
	return t.matchesWeb(raw)
}

func (t Target) matchesApp(raw string) bool {
	scheme, id, _ := strings.Cut(raw, "://") // without "://" the id is "", which is no valid app id
	if !strings.EqualFold(scheme, appScheme) {
		return false
	}
	return strings.TrimSuffix(id, "/") == t.app
}

func (t Target) matchesWeb(raw string) bool {
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if !t.schemeAccepts(u.Scheme) {
		return false
	}
	if normHost(u.Hostname()) != t.host {
		return false // an invalid host normalises to "", which no target has
	}
	port, ok := normPort(u.Scheme, u.Port())
	if !ok {
		return false
	}
	return port == t.port
}

// schemeAccepts reports whether an item URL of scheme s may be offered to t: https pages take https and http
// URLs, http pages only http URLs (AF-3). A target's scheme is https or http, so an http URL for a target of
// another scheme is one for an https page.
func (t Target) schemeAccepts(s string) bool {
	if s == t.scheme {
		return true
	}
	return s == "http"
}

func webScheme(s string) bool {
	_, ok := defaultPorts[s]
	return ok
}

// normHost lowercases h, drops one trailing dot and checks it against AF-1; it returns "" for an invalid host.
func normHost(h string) string {
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	if len(h) > MaxHost {
		return ""
	}
	for label := range strings.SplitSeq(h, ".") {
		if !validLabel(label) {
			return ""
		}
	}
	return h
}

func validLabel(l string) bool {
	if l == "" {
		return false
	}
	if len(l) > MaxLabel {
		return false
	}
	return only(l, hostChars)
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

// normPort returns the port with the default port of the scheme written as "" (AF-3); a port must be 1…65535
// without leading zeros. url.Parse admits only digits in a port; an absent port ("") passes validPort and stays "".
func normPort(scheme, p string) (string, bool) {
	if !validPort(p) {
		return "", false
	}
	if p == defaultPorts[scheme] {
		return "", true
	}
	return p, true
}

func validPort(p string) bool {
	if len(p) > 5 {
		return false // also keeps the sum below from overflowing
	}
	if strings.HasPrefix(p, "0") {
		return false
	}
	n := 0
	for i := range len(p) {
		n = n*10 + int(p[i]-'0')
	}
	return n <= 65535
}

// validApp checks an application id against AF-1.
func validApp(id string) bool {
	if len(id) > MaxApp {
		return false
	}
	for seg := range strings.SplitSeq(id, ".") {
		if !validSegment(seg) {
			return false
		}
	}
	return true
}

func validSegment(s string) bool {
	if s == "" {
		return false
	}
	return only(s, appChars)
}
