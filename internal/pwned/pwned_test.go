package pwned

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/health"
)

// testCert returns a self-signed certificate for the given DNS names and a pool that trusts it.
func testCert(t *testing.T, names ...string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	noErr(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, BasicConstraintsValid: true,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	noErr(t, err)
	cert, err := x509.ParseCertificate(der)
	noErr(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

// rangeServer is a fake range service over TLS. It records every request; handler answers it.
type rangeServer struct {
	srv  *httptest.Server
	mu   sync.Mutex
	reqs []*http.Request
	dial []string // addresses the client asked the dialer for
}

func newRangeServer(t *testing.T, certNames []string, handler http.HandlerFunc) (*rangeServer, *Client) {
	t.Helper()
	rs := &rangeServer{}
	cert, pool := testCert(t, certNames...)
	rs.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rs.mu.Lock()
		rs.reqs = append(rs.reqs, r.Clone(context.Background()))
		rs.mu.Unlock()
		handler(w, r)
	}))
	rs.srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	rs.srv.StartTLS()
	t.Cleanup(rs.srv.Close)
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		rs.mu.Lock()
		rs.dial = append(rs.dial, addr)
		rs.mu.Unlock()
		var d net.Dialer
		return d.DialContext(ctx, network, rs.srv.Listener.Addr().String())
	}
	return rs, New(dial, pool)
}

const okBody = "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n00D4F6E8FA6EECAD2A3AA415EEC418D38EC:2\r\n"

// TestPwnedClientRequest: exactly one GET of /range/<prefix> on the allowed host with the fixed User-Agent and the
// padding header, nothing else (no cookies, no authentication, no query, no body) (HE-16, HE-17).
func TestPwnedClientRequest(t *testing.T) {
	t.Parallel()
	rs, c := newRangeServer(t, []string{pwnedHost}, func(w http.ResponseWriter, _ *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "track", Value: "1"})
		_, _ = w.Write([]byte(okBody))
	})
	for range 2 {
		body, err := c.Range(context.Background(), "5BAA6")
		noErr(t, err)
		if string(body) != okBody {
			t.Fatalf("body %q", body)
		}
	}
	if len(rs.reqs) != 2 {
		t.Fatalf("%d requests", len(rs.reqs))
	}
	for _, r := range rs.reqs {
		if r.Method != http.MethodGet || r.URL.Path != "/range/5BAA6" || r.URL.RawQuery != "" || r.Host != pwnedHost ||
			r.ContentLength > 0 {
			t.Fatalf("request %s %s %q host %s", r.Method, r.URL.Path, r.URL.RawQuery, r.Host)
		}
		for k := range r.Header {
			switch k {
			case "User-Agent", "Add-Padding", "Accept-Encoding":
			default:
				t.Errorf("header %s sent", k)
			}
		}
		if r.Header.Get("User-Agent") != "symbolon" || r.Header.Get("Add-Padding") != "true" || r.Header.Get("Cookie") != "" {
			t.Errorf("headers %v", r.Header)
		}
	}
	for _, a := range rs.dial {
		if a != pwnedAddr {
			t.Fatalf("dialled %s", a)
		}
	}
}

// TestPwnedClientRejects: every answer other than a 200 within the size limit is an error without the prefix in
// its message; redirects are not followed, a certificate for another name and other addresses are refused.
func TestPwnedClientRejects(t *testing.T) {
	t.Parallel()
	exact := strings.Repeat("x", health.MaxRangeBytes)
	handlers := map[string]http.HandlerFunc{
		"status": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) },
		"redirect": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://evil.example.org/range/5BAA6", http.StatusFound)
		},
		"too large": func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(exact + "x")) },
		"cut off": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "100")
			_, _ = w.Write([]byte("short"))
		},
	}
	for name, h := range handlers {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			rs, c := newRangeServer(t, []string{pwnedHost}, h)
			_, err := c.Range(context.Background(), "5BAA6")
			if !errors.Is(err, ErrRequest) || strings.Contains(err.Error(), "5BAA6") {
				t.Fatalf("err %v", err)
			}
			if len(rs.reqs) != 1 {
				t.Fatalf("%d requests (a redirect was followed?)", len(rs.reqs))
			}
		})
	}
	_, c := newRangeServer(t, []string{pwnedHost}, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(exact)) })
	if body, err := c.Range(context.Background(), "5BAA6"); err != nil || len(body) != health.MaxRangeBytes {
		t.Fatalf("exactly MaxRangeBytes: %v", err)
	}
	// A certificate for another name.
	rs, c := newRangeServer(t, []string{"web-01.example.org"}, func(http.ResponseWriter, *http.Request) {})
	if _, err := c.Range(context.Background(), "5BAA6"); !errors.Is(err, ErrRequest) || strings.Contains(err.Error(), "5BAA6") ||
		len(rs.reqs) != 0 {
		t.Fatalf("foreign certificate: %v", err)
	}
	// Invalid prefixes never leave the client.
	for _, p := range []string{"", "5baa6", "5BAA", "5BAA61", "5BAG6", "../x"} {
		if _, err := c.Range(context.Background(), p); !errors.Is(err, ErrRequest) {
			t.Fatalf("prefix %q: %v", p, err)
		}
	}
	// The dialer allows exactly one address.
	called := false
	dial := allowOnly(pwnedAddr, func(context.Context, string, string) (net.Conn, error) { called = true; return nil, nil })
	for _, addr := range []string{"evil.example.org:443", pwnedHost + ":80", "127.0.0.1:443"} {
		if _, err := dial(context.Background(), "tcp", addr); !errors.Is(err, ErrRequest) || called {
			t.Fatalf("%s: %v", addr, err)
		}
	}
	if _, err := dial(context.Background(), "tcp", pwnedAddr); err != nil || !called {
		t.Fatalf("allowed address: %v", err)
	}
}

// TestPwnedClientTimeout: a request that does not finish in time fails (the context here; the client has its own
// 10-second limit).
func TestPwnedClientTimeout(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	_, c := newRangeServer(t, []string{pwnedHost}, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	})
	defer close(release)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.Range(ctx, "5BAA6"); !errors.Is(err, ErrRequest) || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled: %v", err)
	}
	if c.http.Timeout != pwnedTimeout || pwnedTimeout != 10*time.Second {
		t.Fatal("timeout")
	}
	tr := c.http.Transport.(*http.Transport)
	if tr.Proxy != nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS12 || tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("transport settings")
	}
	sys := New(nil, nil)
	if sys.http.Jar != nil || sys.http.Transport.(*http.Transport).TLSClientConfig.RootCAs != nil {
		t.Fatal("system client")
	}
}

// TestPwnedErrorsWithoutURL: withoutURL removes the URL of a client error and keeps other errors.
func TestPwnedErrorsWithoutURL(t *testing.T) {
	t.Parallel()
	inner := errors.New("boom")
	if got := withoutURL(&url.Error{Op: "Get", URL: "https://" + pwnedHost + "/range/5BAA6", Err: inner}); got != inner {
		t.Fatalf("%v", got)
	}
	if got := withoutURL(inner); got != inner {
		t.Fatalf("%v", got)
	}
}

func noErr(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
