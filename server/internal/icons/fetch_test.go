package icons

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"image/color"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/server/internal/push"
)

// upstream is a fake web: one TLS server for every host under example.org, a resolver the test controls, and
// handlers per host and path.
type upstream struct {
	t        *testing.T
	srv      *httptest.Server
	roots    *x509.CertPool
	mu       sync.Mutex
	dns      map[string][]netip.Addr
	dnsErr   error
	lookups  map[string]int
	routes   map[string]http.HandlerFunc // "host/path"
	headers  []http.Header
	loopback netip.Addr
}

func newUpstream(t *testing.T) *upstream {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "example.org"},
		DNSNames: []string{"example.org", "*.example.org"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	u := &upstream{t: t, roots: x509.NewCertPool(), dns: map[string][]netip.Addr{}, lookups: map[string]int{},
		routes: map[string]http.HandlerFunc{}, loopback: netip.MustParseAddr("127.0.0.1")}
	u.roots.AddCert(cert)
	u.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.mu.Lock()
		u.headers = append(u.headers, r.Header.Clone())
		h := u.routes[r.Host+r.URL.Path]
		u.mu.Unlock()
		if h == nil {
			http.NotFound(w, r)
			return
		}
		h(w, r)
	}))
	u.srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	u.srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	u.srv.StartTLS()
	t.Cleanup(u.srv.Close)
	return u
}

// LookupNetIP implements Resolver.
func (u *upstream) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.lookups[host]++
	if u.dnsErr != nil {
		return nil, u.dnsErr
	}
	return u.dns[host], nil
}

// site makes host resolve to the test server (127.0.0.1 stands in for a public address).
func (u *upstream) site(host string) { u.setDNS(host, u.loopback) }

func (u *upstream) setDNS(host string, addrs ...netip.Addr) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.dns[host] = addrs
}

func (u *upstream) route(hostPath string, h http.HandlerFunc) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.routes[hostPath] = h
}

func (u *upstream) serve(hostPath string, body []byte) {
	u.route(hostPath, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) })
}

// allow admits the test server's loopback address besides the public ones.
func (u *upstream) allow(a netip.Addr) bool { return a == u.loopback || push.Public(a) }

func (u *upstream) fetcher(timeout time.Duration) *Fetcher {
	_, port, _ := net.SplitHostPort(u.srv.Listener.Addr().String())
	return NewFetcher(FetcherConfig{Resolver: u, Allow: u.allow, Port: port, Roots: u.roots, Timeout: timeout})
}

func wantOutcome(t *testing.T, f *Fetcher, host string, want Outcome) []byte {
	t.Helper()
	png, got := f.Fetch(context.Background(), host)
	if got != want {
		t.Fatalf("%s: outcome %d, want %d", host, got, want)
	}
	return png
}

func TestFetch(t *testing.T) {
	u := newUpstream(t)
	f := u.fetcher(0)
	green := pngOf(t, 32, 32, color.NRGBA{G: 255, A: 255})
	u.site("www.example.org")
	u.serve("www.example.org/apple-touch-icon.png", []byte("<html>not an image</html>"))
	u.serve("www.example.org/favicon.ico", icoFile(icoEntryData{32, green}))
	if png := wantOutcome(t, f, "www.example.org", Icon); png == nil {
		t.Fatal("no icon")
	}
	// What the site sees: a fixed User-Agent and Accept, no cookies, no referer, no compression.
	for _, h := range u.headers {
		for k := range h {
			switch k {
			case "User-Agent", "Accept":
			default:
				t.Errorf("header %s sent", k)
			}
		}
		if h.Get("User-Agent") != userAgent {
			t.Fatal(h)
		}
	}
	// 404 at both paths: None. A body above MaxFetch: None.
	u.site("empty.example.org")
	wantOutcome(t, f, "empty.example.org", None)
	u.site("big.example.org")
	u.serve("big.example.org/apple-touch-icon.png", append(green, make([]byte, MaxFetch)...))
	wantOutcome(t, f, "big.example.org", None)
	u.site("edge.example.org")
	u.serve("edge.example.org/favicon.ico", append(green, make([]byte, MaxFetch-len(green))...))
	wantOutcome(t, f, "edge.example.org", Icon) // exactly MaxFetch bytes are read (trailing data after IEND is ignored)
	// A body that breaks off: Failed.
	u.site("cut.example.org")
	u.route("cut.example.org/apple-touch-icon.png", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "1000")
		_, _ = w.Write([]byte{1})
	})
	wantOutcome(t, f, "cut.example.org", Failed)
}

func TestFetchTimeout(t *testing.T) {
	u := newUpstream(t)
	f := u.fetcher(200 * time.Millisecond)
	u.site("slow.example.org")
	stall := func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done() // a body that never ends
	}
	u.route("slow.example.org/apple-touch-icon.png", stall)
	u.route("slow.example.org/favicon.ico", func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	start := time.Now()
	wantOutcome(t, f, "slow.example.org", Failed)
	if time.Since(start) > 3*time.Second {
		t.Fatal("timeout not applied")
	}
}

func TestSSRF(t *testing.T) {
	u := newUpstream(t)
	f := u.fetcher(0)
	u.serve("x.example.org/apple-touch-icon.png", pngOf(t, 8, 8, color.Black))
	for name, addrs := range map[string][]netip.Addr{
		"private":    {netip.MustParseAddr("10.0.0.1")},
		"link-local": {netip.MustParseAddr("169.254.169.254")},
		"ula":        {netip.MustParseAddr("fd00::1")},
		"mapped":     {netip.MustParseAddr("::ffff:192.168.1.1")},
		"nat64":      {netip.MustParseAddr("64:ff9b::a00:1")},
		"mixed":      {u.loopback, netip.MustParseAddr("10.0.0.1")},
		"none":       {},
	} {
		u.setDNS("x.example.org", addrs...)
		if _, got := f.Fetch(context.Background(), "x.example.org"); got != Failed {
			t.Errorf("%s: outcome %d", name, got)
		}
		if len(u.headers) != 0 {
			t.Fatalf("%s: the site was reached", name)
		}
	}
	// Loopback is refused by the production rule.
	prod := NewFetcher(FetcherConfig{Resolver: u, Roots: u.roots})
	u.site("x.example.org")
	if _, got := prod.Fetch(context.Background(), "x.example.org"); got != Failed || len(u.headers) != 0 {
		t.Fatal("loopback reached with the production rule")
	}
	// DNS errors.
	u.dnsErr = errors.New("servfail")
	wantOutcome(t, f, "x.example.org", Failed)
	u.dnsErr = nil
	// Rebinding: the answer changes after the first lookup; the connection uses the checked address and each
	// fetch resolves once per new connection, never between check and connect.
	u.lookups = map[string]int{}
	u.route("rebind.example.org/apple-touch-icon.png", func(w http.ResponseWriter, _ *http.Request) {
		u.setDNS("rebind.example.org", netip.MustParseAddr("10.0.0.1"))
		_, _ = w.Write(pngOf(t, 8, 8, color.White))
	})
	u.site("rebind.example.org")
	wantOutcome(t, f, "rebind.example.org", Icon)
	if u.lookups["rebind.example.org"] != 1 {
		t.Fatalf("%d lookups", u.lookups["rebind.example.org"])
	}
}

func TestDialAndControl(t *testing.T) {
	u := newUpstream(t)
	f := u.fetcher(0)
	ctx := context.Background()
	for _, addr := range []string{"no-port", "x.example.org:80", "x.example.org:8443"} {
		if _, err := f.dial(ctx, "tcp", addr); !errors.Is(err, ErrAddress) {
			t.Errorf("%s: %v", addr, err)
		}
	}
	c := control(push.Public)
	for _, a := range []string{"10.0.0.1:443", "127.0.0.1:443", "[::1]:443", "garbage"} {
		if err := c("tcp", a, nil); !errors.Is(err, ErrAddress) {
			t.Errorf("%s: %v", a, err)
		}
	}
	if err := c("tcp", "93.184.216.34:443", nil); err != nil {
		t.Fatal(err)
	}
	// An allowed address where nothing listens: the dial error is returned after trying every address.
	g := NewFetcher(FetcherConfig{Resolver: u, Allow: u.allow, Port: "1", Roots: u.roots})
	u.setDNS("down.example.org", u.loopback, u.loopback)
	if _, err := g.dial(ctx, "tcp", "down.example.org:443"); err == nil || errors.Is(err, ErrAddress) {
		t.Fatal(err)
	}
}

func TestRedirects(t *testing.T) {
	u := newUpstream(t)
	f := u.fetcher(0)
	icon := pngOf(t, 8, 8, color.White)
	redirect := func(to string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, to, http.StatusFound) }
	}
	u.site("www.example.org")
	u.serve("www.example.org/icon.png", icon)
	u.site("a.example.org")
	u.route("a.example.org/apple-touch-icon.png", redirect("https://www.example.org/icon.png"))
	wantOutcome(t, f, "a.example.org", Icon)
	for _, h := range u.headers {
		if h.Get("Referer") != "" {
			t.Fatal("referer sent")
		}
	}
	u.setDNS("internal.example.org", netip.MustParseAddr("192.168.0.10"))
	for name, to := range map[string]string{
		"http":         "http://www.example.org/icon.png",
		"port":         "https://www.example.org:8443/icon.png",
		"user":         "https://u:p@www.example.org/icon.png",
		"internal tld": "https://nas.local/icon.png",
		"ip":           "https://10.0.0.1/icon.png",
		"private dns":  "https://internal.example.org/icon.png",
	} {
		u.headers = nil
		host := strings.ReplaceAll(name, " ", "-") + ".example.org"
		u.site(host)
		u.route(host+"/apple-touch-icon.png", redirect(to))
		if _, got := f.Fetch(context.Background(), host); got == Icon {
			t.Errorf("%s: followed", name)
		}
		if len(u.headers) > 2 {
			t.Errorf("%s: %d requests", name, len(u.headers))
		}
	}
	// A chain of 4 redirects is too long; 3 are fine.
	for i, h := range []string{"r1", "r2", "r3", "r4"} {
		u.site(h + ".example.org")
		next := "https://www.example.org/icon.png"
		if i < 3 {
			next = "https://r" + string(rune('2'+i)) + ".example.org/x"
		}
		u.route(h+".example.org/apple-touch-icon.png", redirect(next))
		u.route(h+".example.org/x", redirect(next))
	}
	wantOutcome(t, f, "r2.example.org", Icon)
	wantOutcome(t, f, "r1.example.org", Failed)
}

func TestFailureFold(t *testing.T) {
	if failure(errStatus, None) != None || failure(errStatus, Failed) != Failed || failure(io.EOF, None) != Failed {
		t.Fatal("failure")
	}
}

func TestFetcherDefaults(t *testing.T) {
	f := NewFetcher(FetcherConfig{})
	if f.resolve != net.DefaultResolver || f.port != "443" || f.timeout != fetchTimeout {
		t.Fatal("defaults")
	}
	if f.allow(netip.MustParseAddr("10.0.0.1")) || !f.allow(netip.MustParseAddr("93.184.216.34")) {
		t.Fatal("allow is not push.Public")
	}
}
