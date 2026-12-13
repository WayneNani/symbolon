package tokens

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
)

// Limits and timeouts of the adapters' HTTP requests.
const (
	// MaxBody is the largest response body an adapter reads; a larger body is ErrResponse.
	MaxBody = 64 << 10
	// DialTimeout bounds the TCP connection and the TLS handshake.
	DialTimeout = 10 * time.Second
	// RequestTimeout bounds a request as a whole, reading the body included.
	RequestTimeout = 30 * time.Second
	// userAgent is the User-Agent of every request.
	userAgent = "symbolon-broker"
)

// Issued is a minted token: the value (never logged), its end and a non-secret reference for the audit log
// (e.g. the token's id or name at the service). String, GoString and Format return crypto.Redacted.
type Issued struct {
	// Value is the token as the service issued it.
	Value []byte
	// Expires is the end of the token's window at the broker.
	Expires time.Time
	// Ref names the token (or its grant) at the service without revealing it.
	Ref string
	// Rotated reports an OAuth 2.0 refresh token grant whose answer carried another refresh token (dropped).
	Rotated bool
}

// String returns crypto.Redacted.
func (Issued) String() string { return crypto.Redacted }

// GoString returns crypto.Redacted.
func (Issued) GoString() string { return crypto.Redacted }

// Format writes crypto.Redacted for every verb, including %d and %x.
func (Issued) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(crypto.Redacted)) }

// NewClient returns the HTTP client of the adapters: roots are the trusted CAs (nil: the system roots), TLS 1.2 or
// later, no proxy from the environment, no redirects followed (a 3xx is returned as it is and every adapter treats
// it as an unexpected status), no cookies, DialTimeout for the connection and the TLS handshake and RequestTimeout
// overall.
func NewClient(roots *x509.CertPool) *http.Client {
	t := &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: DialTimeout}).DialContext,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		TLSHandshakeTimeout:   DialTimeout,
		ResponseHeaderTimeout: RequestTimeout,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          4,
		IdleConnTimeout:       90 * time.Second,
	}
	return &http.Client{Transport: t, Timeout: RequestTimeout, Jar: nil, CheckRedirect: noRedirect}
}

// noRedirect makes the client return a redirect response instead of following it.
func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// errorf wraps e with a message that never contains secret material.
func errorf(e Error, format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{e}, args...)...)
}

// checkTTL refuses a window that is not positive.
func checkTTL(ttl time.Duration) error {
	if ttl <= 0 {
		return errorf(ErrConfig, "ttl must be positive")
	}
	return nil
}

// checkClient refuses a missing HTTP client.
func checkClient(c *http.Client) error {
	if c == nil {
		return errorf(ErrConfig, "no HTTP client (use NewClient)")
	}
	return nil
}

// checkURL validates a service URL: https, or http for a loopback host only (tests), a host, no userinfo and no
// fragment. A base URL (base) must also have no query and no trailing slash, as paths are appended to it.
func checkURL(name, raw string, base bool) error {
	u, err := url.Parse(raw)
	if err != nil {
		return errorf(ErrConfig, "%s does not parse", name)
	}
	if !allowedScheme(u) {
		return errorf(ErrConfig, "%s must be https (http only for a loopback host)", name)
	}
	if u.Host == "" {
		return errorf(ErrConfig, "%s has no host", name)
	}
	if u.User != nil {
		return errorf(ErrConfig, "%s must not contain userinfo", name)
	}
	if strings.Contains(raw, "#") {
		return errorf(ErrConfig, "%s must not contain a fragment", name)
	}
	if base {
		return checkBase(name, raw)
	}
	return nil
}

// checkBase refuses a query or a trailing slash in a base URL.
func checkBase(name, raw string) error {
	if strings.Contains(raw, "?") {
		return errorf(ErrConfig, "%s must not contain a query", name)
	}
	if strings.HasSuffix(raw, "/") {
		return errorf(ErrConfig, "%s must not end in a slash", name)
	}
	return nil
}

// allowedScheme reports whether u is https, or http with a loopback host.
func allowedScheme(u *url.URL) bool {
	switch u.Scheme {
	case "https":
		return true
	case "http":
		return loopback(u.Hostname())
	default:
		return false
	}
}

// loopback reports whether host is "localhost" or a loopback IP address.
func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	return net.ParseIP(host).IsLoopback()
}

// newRequest builds a request with the adapters' common headers; body is nil or the request body of type ctype.
// The method is a constant and the URL was validated (checkURL) and extended by escaped segments only, so the only
// possible failure is a nil ctx: a caller's bug, an invariant (panic).
func newRequest(ctx context.Context, method, u string, body io.Reader, ctype string) *http.Request {
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		panic("tokens: invariant: " + err.Error())
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", ctype)
	}
	return req
}

// send performs req; a transport error (unreachable, timeout, TLS) is ErrUpstream.
func send(c *http.Client, req *http.Request) (*http.Response, error) {
	resp, err := c.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUpstream, err)
	}
	return resp, nil
}

// call performs req and returns the JSON body of a response with status want; any other status (a redirect
// included) is ErrUpstream.
func call(c *http.Client, req *http.Request, want int) ([]byte, error) {
	resp, err := send(c, req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != want {
		return nil, errorf(ErrUpstream, "%s %s: status %d", req.Method, req.URL.Host, resp.StatusCode)
	}
	return readJSON(resp)
}

// readJSON reads a body of at most MaxBody bytes with the media type application/json (parameters allowed).
func readJSON(resp *http.Response) ([]byte, error) {
	mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil {
		return nil, errorf(ErrResponse, "no valid content type")
	}
	if mt != "application/json" {
		return nil, errorf(ErrResponse, "content type %q is not application/json", mt)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxBody+1))
	if err != nil {
		return nil, fmt.Errorf("%w: reading the body: %w", ErrUpstream, err)
	}
	if len(b) > MaxBody {
		return nil, errorf(ErrResponse, "body exceeds %d bytes", MaxBody)
	}
	return b, nil
}

// object parses a JSON object into its members (exact names; the last of duplicate names wins as in
// encoding/json). Anything but an object is ErrResponse.
func object(b []byte) (map[string]json.RawMessage, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, errorf(ErrResponse, "not a JSON object")
	}
	if m == nil {
		return nil, errorf(ErrResponse, "JSON null instead of an object")
	}
	return m, nil
}

// stringMember returns the string member key of m; a missing member, null or another type is ErrResponse.
func stringMember(m map[string]json.RawMessage, key string) (string, error) {
	raw, ok := m[key]
	if !ok {
		return "", errorf(ErrResponse, "member %q missing", key)
	}
	var s *string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", errorf(ErrResponse, "member %q is not a string", key)
	}
	if s == nil {
		return "", errorf(ErrResponse, "member %q is null", key)
	}
	return *s, nil
}

// objectMember returns the member key of m as a JSON object; a missing member, null or another type is ErrResponse.
func objectMember(m map[string]json.RawMessage, key string) (map[string]json.RawMessage, error) {
	raw, ok := m[key]
	if !ok {
		return nil, errorf(ErrResponse, "member %q missing", key)
	}
	var o map[string]json.RawMessage
	if err := json.Unmarshal(raw, &o); err != nil {
		return nil, errorf(ErrResponse, "member %q is not an object", key)
	}
	if o == nil {
		return nil, errorf(ErrResponse, "member %q is null", key)
	}
	return o, nil
}

// arrayMember returns the elements of the member key of m, a JSON array of at most limit elements; a missing
// member, null, another type or a longer array is ErrResponse.
func arrayMember(m map[string]json.RawMessage, key string, limit int) ([]json.RawMessage, error) {
	raw, ok := m[key]
	if !ok {
		return nil, errorf(ErrResponse, "member %q missing", key)
	}
	var a []json.RawMessage
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, errorf(ErrResponse, "member %q is not an array", key)
	}
	if a == nil {
		return nil, errorf(ErrResponse, "member %q is null", key)
	}
	if len(a) > limit {
		return nil, errorf(ErrResponse, "member %q has more than %d entries", key, limit)
	}
	return a, nil
}

// positiveMember returns the member key of m as a positive integer that fits int64; it must be a JSON number
// without fraction or exponent.
func positiveMember(m map[string]json.RawMessage, key string) (int64, error) {
	raw, ok := m[key]
	if !ok {
		return 0, errorf(ErrResponse, "member %q missing", key)
	}
	n, err := strconv.ParseInt(string(raw), 10, 64)
	if err != nil {
		return 0, errorf(ErrResponse, "member %q is not an integer", key)
	}
	if n <= 0 {
		return 0, errorf(ErrResponse, "member %q is not positive", key)
	}
	return n, nil
}

// visible reports whether s is non-empty, at most limit bytes long and consists of visible ASCII (0x21…0x7e) only,
// so that it can be sent in an Authorization header as it is.
func visible(s string, limit int) bool {
	if s == "" {
		return false
	}
	if len(s) > limit {
		return false
	}
	return within(s, 0x21, 0x7e)
}

// printable reports whether s is at most limit bytes of printable ASCII (0x20…0x7e); min is its minimum length.
func printable(s string, minLen, limit int) bool {
	if len(s) < minLen {
		return false
	}
	if len(s) > limit {
		return false
	}
	return within(s, 0x20, 0x7e)
}

// within reports whether every byte of s is in lo…hi.
func within(s string, lo, hi byte) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < lo {
			return false
		}
		if s[i] > hi {
			return false
		}
	}
	return true
}

// only reports whether s is 1…limit bytes long and every byte of s is in alphabet.
func only(s, alphabet string, limit int) bool {
	if s == "" {
		return false
	}
	if len(s) > limit {
		return false
	}
	return allIn(s, alphabet)
}

// allIn reports whether every byte of s is in alphabet.
func allIn(s, alphabet string) bool {
	for i := 0; i < len(s); i++ {
		if strings.IndexByte(alphabet, s[i]) < 0 {
			return false
		}
	}
	return true
}

// Alphabets of configuration values.
const (
	lowerHex = "0123456789abcdef"
	anyHex   = "0123456789abcdefABCDEF"
	letters  = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	digits   = "0123456789"
	// b64token is the token68 alphabet of a bearer token (RFC 6750 §2.1) without the trailing '='.
	b64tokenAB     = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~+/"
	forgejoScopeAB = "abcdefghijklmnopqrstuvwxyz:-"
	permissionAB   = "abcdefghijklmnopqrstuvwxyz_"
	repositoryAB   = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-"
)
