// Package pwned is the client of the Pwned Passwords range API (spec/10 §5.1, HE-16, HE-17), shared by the CLI and the
// desktop app. It is the only network contact of the health check: exactly one host over HTTPS on port 443, enforced in
// the dialer; no proxy, no redirects, no cookies, no authentication; only the 5-digit prefix is sent, with the padding
// header and a fixed User-Agent.
package pwned

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/health"
)

const (
	pwnedHost      = "api.pwnedpasswords.com"
	pwnedAddr      = pwnedHost + ":443"
	pwnedUserAgent = "symbolon"
	pwnedTimeout   = 10 * time.Second
)

// ErrRequest is a failed range request. Its messages never contain the prefix (HE-3): URL errors are unwrapped.
var ErrRequest = errors.New("the breach check (Have I Been Pwned) failed")

// dialFunc opens a TCP connection.
type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Client implements health.Fetcher.
type Client struct {
	http *http.Client
}

// New returns the client. dial is the underlying dialer (nil: the system's); roots are the trusted CAs
// (nil: the system roots). Tests pass a dialer that reaches a local server and that server's CA.
func New(dial dialFunc, roots *x509.CertPool) *Client {
	if dial == nil {
		dial = (&net.Dialer{Timeout: pwnedTimeout}).DialContext
	}
	t := &http.Transport{
		Proxy:                 nil,
		DialContext:           allowOnly(pwnedAddr, dial),
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		TLSHandshakeTimeout:   pwnedTimeout,
		ResponseHeaderTimeout: pwnedTimeout,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          1,
	}
	return &Client{http: &http.Client{Transport: t, Timeout: pwnedTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// allowOnly wraps a dialer so that it connects to exactly one address (the allow-list of HE-17).
func allowOnly(allowed string, dial dialFunc) dialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != allowed {
			return nil, fmt.Errorf("%w: connection to %s refused (only %s is allowed)", ErrRequest, addr, allowed)
		}
		return dial(ctx, network, addr)
	}
}

// pwnedPrefix reports whether p is 5 upper-case hex digits.
func pwnedPrefix(p string) bool {
	if len(p) != health.PrefixSize {
		return false
	}
	return strings.Trim(p, "0123456789ABCDEF") == ""
}

// Range fetches the range response of a prefix (HE-16, HE-18).
func (c *Client) Range(ctx context.Context, prefix string) ([]byte, error) {
	if !pwnedPrefix(prefix) {
		return nil, fmt.Errorf("%w: invalid prefix", ErrRequest)
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+pwnedHost+"/range/"+prefix, nil) // a constant URL with a checked prefix always parses
	req.Header = http.Header{"User-Agent": {pwnedUserAgent}, "Add-Padding": {"true"}}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrRequest, withoutURL(err))
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: status %d", ErrRequest, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, health.MaxRangeBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrRequest, withoutURL(err))
	}
	if len(body) > health.MaxRangeBytes {
		return nil, fmt.Errorf("%w: the response exceeds %d bytes", ErrRequest, health.MaxRangeBytes)
	}
	return body, nil
}

// withoutURL drops the request URL (which names the prefix) from a client error.
func withoutURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}
