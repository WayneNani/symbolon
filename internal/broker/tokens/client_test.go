package tokens

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
)

// now is the fixed clock of the tests.
var now = time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)

// server starts a fake service: TLS through the server's own CA and NewClient, or loopback http.
func server(t *testing.T, useTLS bool, h http.HandlerFunc) (string, *http.Client) {
	t.Helper()
	if useTLS {
		srv := httptest.NewTLSServer(h)
		t.Cleanup(srv.Close)
		pool := x509.NewCertPool()
		pool.AddCert(srv.Certificate())
		return srv.URL, NewClient(pool)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv.URL, NewClient(nil)
}

// reply writes a JSON answer.
func reply(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

// isErr fails the test unless err is target.
func isErr(t *testing.T, err, target error) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Fatalf("error %v, want %v", err, target)
	}
}

// hijack answers with raw bytes and closes the connection (a truncated body).
func hijack(t *testing.T, w http.ResponseWriter, raw string) {
	t.Helper()
	conn, buf, err := w.(http.Hijacker).Hijack()
	if err != nil {
		t.Errorf("hijack: %v", err)
		return
	}
	_, _ = buf.WriteString(raw)
	_ = buf.Flush()
	_ = conn.Close()
}

func TestIssuedRedacted(t *testing.T) {
	is := Issued{Value: []byte("tok-secret-value"), Expires: now, Ref: "ref"}
	for _, s := range []string{
		is.String(), is.GoString(),
		fmt.Sprintf("%v|%+v|%#v|%s|%d|%x|%q", is, is, is, is, is, is, is),
		fmt.Sprint(&is), fmt.Sprintf("%v", []Issued{is}),
	} {
		if strings.Contains(s, "secret") {
			t.Fatalf("value printed: %s", s)
		}
		if !strings.Contains(s, crypto.Redacted) {
			t.Fatalf("not redacted: %s", s)
		}
	}
}

func TestNewClient(t *testing.T) {
	pool := x509.NewCertPool()
	c := NewClient(pool)
	tr := c.Transport.(*http.Transport)
	if tr.Proxy != nil {
		t.Fatal("proxy from the environment")
	}
	if tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatal("TLS minimum")
	}
	if tr.TLSClientConfig.RootCAs != pool {
		t.Fatal("roots")
	}
	if tr.TLSHandshakeTimeout != 10*time.Second {
		t.Fatal("handshake timeout")
	}
	if tr.ResponseHeaderTimeout != 30*time.Second {
		t.Fatal("header timeout")
	}
	if c.Timeout != 30*time.Second {
		t.Fatal("timeout")
	}
	if c.Jar != nil {
		t.Fatal("cookie jar")
	}
	if !errors.Is(c.CheckRedirect(nil, nil), http.ErrUseLastResponse) {
		t.Fatal("redirect followed")
	}
	if NewClient(nil).Transport.(*http.Transport).TLSClientConfig.RootCAs != nil {
		t.Fatal("system roots expected")
	}
}

// TestNewClientRedirect: a redirect is returned as it is (and refused by call), the target is never requested.
func TestNewClientRedirect(t *testing.T) {
	followed := false
	u, c := server(t, true, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/target" {
			followed = true
		}
		http.Redirect(w, r, "/target", http.StatusFound)
	})
	_, err := call(c, newRequest(context.Background(), http.MethodGet, u+"/start", nil, ""), http.StatusOK)
	isErr(t, err, ErrUpstream)
	if !strings.Contains(err.Error(), "status 302") {
		t.Fatalf("error %v", err)
	}
	if followed {
		t.Fatal("redirect followed")
	}
}

// TestNewClientUntrusted: a server outside the roots is ErrUpstream.
func TestNewClientUntrusted(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	_, err := call(NewClient(x509.NewCertPool()), newRequest(context.Background(), http.MethodGet, srv.URL, nil, ""), 200)
	isErr(t, err, ErrUpstream)
}

func TestNewRequestInvariant(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("no panic for a nil context")
		}
	}()
	var ctx context.Context
	newRequest(ctx, http.MethodGet, "https://example.org", nil, "")
}

func TestNewRequestHeaders(t *testing.T) {
	r := newRequest(context.Background(), http.MethodGet, "https://example.org", nil, "text/plain")
	if r.Header.Get("Content-Type") != "" {
		t.Fatal("content type without body")
	}
	if r.Header.Get("User-Agent") != "symbolon-broker" {
		t.Fatal("user agent")
	}
	if r.Header.Get("Accept") != "application/json" {
		t.Fatal("accept")
	}
	r = newRequest(context.Background(), http.MethodPost, "https://example.org", strings.NewReader("x"), "text/plain")
	if r.Header.Get("Content-Type") != "text/plain" {
		t.Fatal("content type")
	}
}

func TestCheckURL(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		base bool
		ok   bool
	}{
		{"https://example.org", true, true},
		{"https://example.org/forgejo", true, true},
		{"https://example.org:8443/a/b", true, true},
		{"http://127.0.0.1:3000", true, true},
		{"http://[::1]:3000", true, true},
		{"http://localhost:3000", true, true},
		{"http://example.org", true, false},
		{"http://10.0.0.1", true, false},
		{"ftp://example.org", true, false},
		{"example.org", true, false},
		{"https://", true, false},
		{"https:opaque", true, false},
		{"https://user:pw@example.org", true, false},
		{"https://user@example.org", true, false},
		{"https://example.org#f", true, false},
		{"https://example.org#", true, false},
		{"https://example.org?q=1", true, false},
		{"https://example.org?", true, false},
		{"https://example.org/", true, false},
		{"https://example.org/a/", true, false},
		{"https://exa mple.org", true, false},
		{"https://example.org/%zz", true, false},
		{"https://example.org:x", true, false},
		{"https://example.org/token?realm=a", false, true},
		{"https://example.org/token/", false, true},
		{"https://example.org/token#f", false, false},
		{"http://example.org/token", false, false},
		{"", false, false},
	} {
		err := checkURL("u", tc.raw, tc.base)
		if tc.ok {
			if err != nil {
				t.Errorf("%q base=%v: %v", tc.raw, tc.base, err)
			}
			continue
		}
		if !errors.Is(err, ErrConfig) {
			t.Errorf("%q base=%v: %v, want ErrConfig", tc.raw, tc.base, err)
		}
	}
}

func TestCheckTTLAndClient(t *testing.T) {
	isErr(t, checkTTL(0), ErrConfig)
	isErr(t, checkTTL(-time.Second), ErrConfig)
	if checkTTL(1) != nil {
		t.Fatal("1 ns refused")
	}
	isErr(t, checkClient(nil), ErrConfig)
	if checkClient(&http.Client{}) != nil {
		t.Fatal("client refused")
	}
}

func TestReadJSON(t *testing.T) {
	for _, tc := range []struct {
		ctype string
		body  string
		want  error
	}{
		{"application/json", "{}", nil},
		{"application/json; charset=utf-8", "{}", nil},
		{"Application/JSON", "{}", nil},
		{"", "{}", ErrResponse},
		{"text/html", "{}", ErrResponse},
		{"application/jsonx", "{}", ErrResponse},
		{"application/problem+json", "{}", ErrResponse},
		{"application/json; charset", "{}", ErrResponse},
		{"application/json", strings.Repeat(" ", MaxBody-2) + "{}", nil},
		{"application/json", strings.Repeat(" ", MaxBody-1) + "{}", ErrResponse},
	} {
		resp := &http.Response{Header: http.Header{"Content-Type": {tc.ctype}}, Body: io.NopCloser(strings.NewReader(tc.body))}
		b, err := readJSON(resp)
		if tc.want == nil {
			if err != nil {
				t.Errorf("%q: %v", tc.ctype, err)
			}
			if string(b) != tc.body {
				t.Errorf("%q: body changed", tc.ctype)
			}
			continue
		}
		isErr(t, err, tc.want)
	}
}

// TestCallTruncated: a body cut off by the server is ErrUpstream.
func TestCallTruncated(t *testing.T) {
	u, c := server(t, false, func(w http.ResponseWriter, _ *http.Request) {
		hijack(t, w, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"a\":")
	})
	_, err := call(c, newRequest(context.Background(), http.MethodGet, u, nil, ""), http.StatusOK)
	isErr(t, err, ErrUpstream)
	if errors.Is(err, ErrResponse) {
		t.Fatal("both")
	}
}

// TestCallUnreachable: a closed port is ErrUpstream.
func TestCallUnreachable(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	_, err = call(NewClient(nil), newRequest(context.Background(), http.MethodGet, "http://"+addr, nil, ""), 200)
	isErr(t, err, ErrUpstream)
}

// TestCallCanceled: a canceled context is ErrUpstream and keeps context.Canceled.
func TestCallCanceled(t *testing.T) {
	u, c := server(t, false, func(w http.ResponseWriter, _ *http.Request) { reply(w, 200, "{}") })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := call(c, newRequest(ctx, http.MethodGet, u, nil, ""), http.StatusOK)
	isErr(t, err, ErrUpstream)
	isErr(t, err, context.Canceled)
}

func TestCallStatus(t *testing.T) {
	u, c := server(t, false, func(w http.ResponseWriter, _ *http.Request) { reply(w, 500, `{"token":"leak"}`) })
	_, err := call(c, newRequest(context.Background(), http.MethodGet, u, nil, ""), http.StatusOK)
	isErr(t, err, ErrUpstream)
	if strings.Contains(err.Error(), "leak") {
		t.Fatal("body in error")
	}
}

func TestMembers(t *testing.T) {
	for _, b := range []string{"", "null", "[]", `"x"`, "1", "{", `{"a":1} x`, `{"a":1}{}`} {
		_, err := object([]byte(b))
		isErr(t, err, ErrResponse)
	}
	m, err := object([]byte(`{"s":"v","n":null,"i":7,"z":0,"neg":-1,"f":1.5,"e":1e3,"str":"5","big":9223372036854775808,"max":9223372036854775807}`))
	if err != nil {
		t.Fatal(err)
	}
	if s, err := stringMember(m, "s"); err != nil || s != "v" {
		t.Fatalf("%q %v", s, err)
	}
	for _, k := range []string{"n", "i", "missing", "S"} {
		_, err := stringMember(m, k)
		isErr(t, err, ErrResponse)
	}
	if n, err := positiveMember(m, "i"); err != nil || n != 7 {
		t.Fatalf("%d %v", n, err)
	}
	if n, err := positiveMember(m, "max"); err != nil || n != 1<<63-1 {
		t.Fatalf("%d %v", n, err)
	}
	for _, k := range []string{"z", "neg", "f", "e", "str", "big", "n", "s", "missing"} {
		_, err := positiveMember(m, k)
		isErr(t, err, ErrResponse)
	}
}

func TestAlphabets(t *testing.T) {
	if visible("", 5) || !visible("abcde", 5) || visible("abcdef", 5) || visible("a b", 5) || visible("a\x7f", 5) ||
		!visible("!~", 5) || visible("é", 5) {
		t.Fatal("visible")
	}
	if !printable("", 0, 3) || printable("", 1, 3) || !printable("a b", 1, 3) || printable("abcd", 1, 3) ||
		printable("a\tb", 1, 3) || printable("\x7f", 1, 3) || !printable("~", 1, 3) || !printable(" ", 1, 3) {
		t.Fatal("printable")
	}
	if only("", "a", 3) || !only("aaa", "a", 3) || only("aaaa", "a", 3) || only("ab", "a", 3) {
		t.Fatal("only")
	}
	if !loopback("localhost") || !loopback("127.0.0.2") || !loopback("::1") || loopback("example.org") || loopback("10.0.0.1") {
		t.Fatal("loopback")
	}
}

// readAll is a test helper that reads a request body.
func readAll(t *testing.T, r *http.Request) string {
	t.Helper()
	b, err := io.ReadAll(bufio.NewReader(r.Body))
	if err != nil {
		t.Errorf("body: %v", err)
	}
	return string(b)
}
