package webauthn

import (
	"strconv"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/WayneNani/symbolon/core/rpid"
)

// Site is the origin of a request with the RP ID it asks for.
type Site struct {
	Origin string // https://host[:port], as the browser serialises it
	Host   string
	RPID   string
}

// NewSite checks an https origin from the browser or the operating system, never from the page, and the form of the RP
// ID of the options; an absent one is the host. It does not check that the RP ID belongs to the origin: that is
// CheckRPID where the app builds the client data, and the browser's part where it gives their hash (PA-7, PA-8).
func NewSite(origin, id string) (Site, error) {
	rest, ok := strings.CutPrefix(origin, "https://")
	if !ok {
		return Site{}, ErrSite
	}
	host, port, hasPort := strings.Cut(rest, ":")
	if hasPort {
		if n, _ := strconv.ParseUint(port, 10, 16); strconv.FormatUint(n, 10) != port { // also what is no port number
			return Site{}, ErrSite
		}
	}
	if rpid.Check(host) != nil {
		return Site{}, ErrSite
	}
	if id == "" {
		id = host
	}
	if rpid.Check(id) != nil {
		return Site{}, ErrSite
	}
	return Site{Origin: origin, Host: host, RPID: id}, nil
}

// CheckRPID returns nil if the RP ID is the host of the origin or a suffix of it at a label boundary that is longer than the
// public suffix of the host (PA-7; HTML, "is a registrable domain suffix of or is equal to"): otherwise a.github.io could make
// a passkey for github.io, or x.s3.amazonaws.com one for amazonaws.com, that others below it may ask for.
func (s Site) CheckRPID() error {
	if s.RPID == s.Host {
		return nil
	}
	if !strings.HasSuffix(s.Host, "."+s.RPID) {
		return ErrSite
	}
	if suffix, _ := publicsuffix.PublicSuffix(s.Host); strings.HasSuffix("."+suffix, "."+s.RPID) {
		return ErrSite
	}
	return nil
}
