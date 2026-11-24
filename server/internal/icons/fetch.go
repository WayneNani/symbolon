// Package icons is the optional icon service symbolon-icons (spec/19 §3, AP 3.11): it fetches the icon of a host
// from two fixed paths over HTTPS on port 443, reaching only public addresses (IC-24), renders it into the canonical
// 64 × 64 PNG of core/icons (IC-27), caches results in memory (IC-28) and answers the padded CBOR requests of
// clients (IC-21, IC-22, IC-29). It has no accounts, no state on disk and logs neither hosts nor client addresses
// (IC-30).
package icons

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"

	core "github.com/WayneNani/symbolon/core/icons"
	"github.com/WayneNani/symbolon/server/internal/push"
)

// Limits of IC-24 and IC-25.
const (
	// MaxFetch is the largest body read from a web site.
	MaxFetch      = 512 << 10
	fetchTimeout  = 5 * time.Second
	dialTimeout   = 3 * time.Second
	maxRedirects  = 3
	maxHeaderSize = 16 << 10
	userAgent     = "symbolon-icons"
)

// paths are fetched in this order (IC-23).
var paths = []string{"/apple-touch-icon.png", "/favicon.ico"}

var (
	// ErrAddress: the host resolves to (or a socket would connect to) an address that is not public (IC-24).
	ErrAddress = errors.New("icons: address not public")
	// errRedirect: a redirect outside IC-24.
	errRedirect = errors.New("icons: redirect not allowed")
)

// Resolver resolves host names (net.DefaultResolver; tests use a fake).
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Outcome is the result of fetching one host.
type Outcome int

// Outcomes of a fetch (IC-28 keeps them for different times).
const (
	// Icon: an image was found and rendered.
	Icon Outcome = iota
	// None: the site answered, but with no usable image at either path.
	None
	// Failed: a network, DNS, TLS or address failure; tried again sooner.
	Failed
)

// Fetcher fetches icons from web sites (IC-23…IC-25).
type Fetcher struct {
	resolve Resolver
	allow   func(netip.Addr) bool
	port    string
	timeout time.Duration
	client  *http.Client
}

// FetcherConfig configures a Fetcher. Zero values are the production settings.
type FetcherConfig struct {
	// Resolver resolves host names; nil means net.DefaultResolver.
	Resolver Resolver
	// Allow decides which addresses may be reached; nil means push.Public (IC-24). The command sets it to admit
	// private addresses only for tests on a loopback listener (IC-31).
	Allow func(netip.Addr) bool
	// Port is the port connected to; "" means 443. Tests point it at a local server.
	Port string
	// Roots are the trusted CAs; nil means the system roots.
	Roots *x509.CertPool
	// Timeout is the limit per URL; 0 means 5 s.
	Timeout time.Duration
}

// NewFetcher returns a Fetcher.
func NewFetcher(cfg FetcherConfig) *Fetcher {
	f := &Fetcher{resolve: cfg.Resolver, allow: cfg.Allow, port: cfg.Port, timeout: cfg.Timeout}
	if f.resolve == nil {
		f.resolve = net.DefaultResolver
	}
	if f.allow == nil {
		f.allow = push.Public
	}
	if f.port == "" {
		f.port = "443"
	}
	if f.timeout == 0 {
		f.timeout = fetchTimeout
	}
	t := &http.Transport{
		Proxy:                  nil,
		DialContext:            f.dial,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: cfg.Roots},
		TLSHandshakeTimeout:    dialTimeout,
		ResponseHeaderTimeout:  f.timeout,
		DisableCompression:     true,
		MaxResponseHeaderBytes: maxHeaderSize,
		MaxIdleConns:           16,
		IdleConnTimeout:        30 * time.Second,
		ForceAttemptHTTP2:      true,
	}
	f.client = &http.Client{Transport: t, CheckRedirect: checkRedirect}
	return f
}

// checkRedirect allows at most maxRedirects redirects, each to https on the default port, without user info, to a
// valid icon host that is not internal (IC-24); the dialer checks its addresses again. No Referer is sent.
func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) > maxRedirects {
		return errRedirect
	}
	if req.URL.Scheme != "https" {
		return errRedirect
	}
	if req.URL.Port() != "" {
		return errRedirect
	}
	if req.URL.User != nil {
		return errRedirect
	}
	if !core.ValidHost(req.URL.Hostname()) {
		return errRedirect
	}
	req.Header.Del("Referer")
	return nil
}

// dial resolves the host once, refuses it if any address is not allowed, and connects to the checked addresses only
// (no second resolution: DNS rebinding between check and connect is impossible). The socket's control hook checks
// the address again (IC-24).
func (f *Fetcher) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, ErrAddress
	}
	if port != "443" {
		return nil, ErrAddress // the URLs and redirects allow no other port
	}
	addrs, err := f.resolve.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, ErrAddress
	}
	for _, a := range addrs {
		if !f.allow(a) {
			return nil, ErrAddress
		}
	}
	d := &net.Dialer{Timeout: dialTimeout, Control: control(f.allow)}
	var last error
	for _, a := range addrs {
		c, err := d.DialContext(ctx, network, net.JoinHostPort(a.Unmap().String(), f.port))
		if err == nil {
			return c, nil
		}
		last = err
	}
	return nil, last
}

// control checks the address a socket is about to connect to (IC-24).
func control(allow func(netip.Addr) bool) func(network, address string, _ syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return ErrAddress
		}
		if !allow(ap.Addr()) {
			return ErrAddress
		}
		return nil
	}
}

// Fetch tries the paths of IC-23 for a valid icon host and returns the rendered icon.
func (f *Fetcher) Fetch(ctx context.Context, host string) ([]byte, Outcome) {
	outcome := None
	for _, p := range paths {
		body, err := f.get(ctx, "https://"+host+p)
		if err != nil {
			outcome = failure(err, outcome)
			continue
		}
		if png, err := Render(body); err == nil {
			return png, Icon
		}
	}
	return nil, outcome
}

// errStatus: the site answered, but not with 200.
var errStatus = errors.New("icons: no icon at this path")

// failure folds the error of one path into the outcome: an answer without an icon is None, anything else Failed.
func failure(err error, prev Outcome) Outcome {
	if errors.Is(err, errStatus) {
		return prev
	}
	return Failed
}

// get fetches one URL within the timeout and at most MaxFetch bytes.
func (f *Fetcher) get(ctx context.Context, url string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, f.timeout)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil) // a valid icon host and a fixed path parse
	req.Header = http.Header{"User-Agent": {userAgent}, "Accept": {"image/png, image/x-icon"}}
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, errStatus
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxFetch+1))
	if err != nil {
		return nil, err
	}
	if len(body) > MaxFetch {
		return nil, errStatus // too large: no icon here
	}
	return body, nil
}
