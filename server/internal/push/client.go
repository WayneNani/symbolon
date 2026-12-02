package push

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"syscall"
	"time"
)

// Timeouts of the outbound client (NT-16).
const (
	requestTimeout = 10 * time.Second
	dialTimeout    = 5 * time.Second
)

// ErrAddress is returned by the dialer for an address the notifier must not reach (NT-17).
var ErrAddress = errors.New("push: address not public")

// reserved are special-purpose ranges (IANA registries) that netip's predicates do not cover: this network,
// CGNAT, IETF protocol assignments, documentation, benchmarking, reserved, NAT64 (which reaches IPv4 behind it),
// discard-only, 6to4 and site-local.
var reserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("fec0::/10"),
}

// Public reports whether a is a public unicast address: not loopback, private (RFC 1918, RFC 4193), link-local,
// multicast, broadcast, unspecified or one of the reserved ranges; IPv4-mapped addresses are judged as IPv4.
func Public(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() { // loopback, link-local, multicast, unspecified, broadcast
		return false
	}
	if a.IsPrivate() {
		return false
	}
	for _, p := range reserved {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// control runs after name resolution, on the address the socket is about to connect to, so a DNS answer cannot
// point the notifier at an internal service (NT-17).
func control(allowPrivate bool) func(network, address string, _ syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		if allowPrivate {
			return nil
		}
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return ErrAddress
		}
		if !Public(ap.Addr()) {
			return ErrAddress
		}
		return nil
	}
}

// ErrRoots is a CA bundle for the push client (SYMBOLON_PUSH_CA) that is not only PEM certificates.
var ErrRoots = errors.New("push: the CA bundle must hold only PEM certificates, at least one")

// ParseRoots reads the operator's CA bundle for the push client (NT-21): PEM blocks of type CERTIFICATE only, at
// least one, each a valid certificate. Anything else (a private key in the file by mistake, trailing junk) is
// refused, so the server never starts with a bundle that trusts less or other than the operator meant. Errors name
// no content of the file.
func ParseRoots(b []byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	n := 0
	for {
		var block *pem.Block
		block, b = pem.Decode(b)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, ErrRoots
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, ErrRoots
		}
		pool.AddCert(c)
		n++
	}
	if n == 0 {
		return nil, ErrRoots
	}
	if len(strings.TrimSpace(string(b))) != 0 {
		return nil, ErrRoots
	}
	return pool, nil
}

// NewClient returns the notifier's HTTP client (NT-17): TLS 1.2 or newer, no proxy from the environment, no
// redirects, no cookies, a 10 s limit per request and, unless allowPrivate, only public addresses. roots is the
// operator's CA bundle (SYMBOLON_PUSH_CA, NT-21) and replaces the system roots for this client only; nil means the
// system roots.
func NewClient(allowPrivate bool, roots *x509.CertPool) *http.Client {
	d := &net.Dialer{Timeout: dialTimeout, Control: control(allowPrivate)}
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           d.DialContext,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   dialTimeout,
		ResponseHeaderTimeout: requestTimeout,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       90 * time.Second,
		DisableCompression:    true,
	}
	return &http.Client{
		Transport:     tr,
		Timeout:       requestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}
