package machinehost

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/testing/harness/machineworld"
)

// writeCert writes a self-signed certificate for 127.0.0.1 and its key into dir.
func writeCert(t *testing.T, dir string, serial int64) (cert, key string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ok(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	ok(t, err)
	kb, err := x509.MarshalPKCS8PrivateKey(k)
	ok(t, err)
	cert, key = filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	ok(t, os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	ok(t, os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0o600))
	return cert, key
}

// TestServerTLS: the certificate files are loaded again only when their size or modification time changed, and a
// broken renewal fails the handshake instead of serving an old or no certificate silently.
func TestServerTLS(t *testing.T) {
	dir := t.TempDir()
	if _, err := ServerTLS(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	cert, key := writeCert(t, dir, 1)
	c, err := ServerTLS(cert, key)
	ok(t, err)
	if c.MinVersion != tls.VersionTLS13 {
		t.Fatal("TLS version")
	}
	c1, err := c.GetCertificate(nil)
	ok(t, err)
	fi, err := os.Stat(cert)
	ok(t, err)
	ok(t, os.WriteFile(cert, bytes.Repeat([]byte("x"), int(fi.Size())), 0o600))
	ok(t, os.Chtimes(cert, fi.ModTime(), fi.ModTime()))
	if c2, err := c.GetCertificate(nil); err != nil || c2 != c1 {
		t.Fatal("same stamp not served from memory")
	}
	later := fi.ModTime().Add(time.Minute)
	ok(t, os.Chtimes(cert, later, later))
	if _, err := c.GetCertificate(nil); err == nil {
		t.Fatal("broken renewal served")
	}
	writeCert(t, dir, 2)
	ok(t, os.Chtimes(cert, later.Add(time.Minute), later.Add(time.Minute)))
	if c3, err := c.GetCertificate(nil); err != nil || c3 == c1 {
		t.Fatal("renewal not loaded")
	}
}

func TestFiles(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		ok(t, os.WriteFile(p, []byte(content), 0o600))
		return p
	}
	f := write("f", "0123456789")
	b, err := ReadFile(f, 10)
	ok(t, err)
	if string(b) != "0123456789" {
		t.Fatalf("%q", b)
	}
	home := t.TempDir()
	w := machineworld.New(t, 1_000_000, "prod", home)
	m, err := OpenMachine(home, w.Now)
	ok(t, err)
	if m.Identity().ID() != w.Machine.Identity().ID() {
		t.Fatal("another machine")
	}
	empty := t.TempDir()
	ok(t, os.WriteFile(filepath.Join(empty, PlatformFile), machineworld.Platform, 0o600))
	short := t.TempDir()
	ok(t, os.WriteFile(filepath.Join(short, PlatformFile), machineworld.Platform[1:], 0o600))
	for want, err := range map[string]error{
		"f is larger than 9 bytes": second(ReadFile(f, 9)),
		"e is empty":               second(ReadFile(write("e", ""), 9)),
		"is a directory":           second(ReadFile(dir, 9)),
		"no such file":             second(ReadFile(filepath.Join(dir, "nope"), 9)),
		"platform secret: platform-secret is not 32 bytes": second(OpenMachine(short, w.Now)),
		"platform secret: open":                            second(OpenMachine(dir, w.Now)),
		"the machine does not open":                        second(OpenMachine(empty, w.Now)),
		"f holds no PEM certificate":                       second(Roots(f)),
		"big.pem is larger than 1048576 bytes":             second(Roots(write("big.pem", strings.Repeat("x", maxCA+1)))),
	} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("got %v, want %q", err, want)
		}
	}
	if p, err := Roots(""); p != nil || err != nil {
		t.Fatal(p, err)
	}
	cert, _ := writeCert(t, dir, 1)
	if p, err := Roots(cert); p == nil || err != nil {
		t.Fatal(p, err)
	}
	if n := UnixClock(func() time.Time { return time.Unix(-5, 0) })(); n != 0 {
		t.Fatalf("a clock before 1970 is %d", n)
	}
	for addr, want := range map[string]bool{"127.0.0.1:0": true, "[::1]:8081": true, "0.0.0.0:8081": false,
		"localhost:8081": false, "127.0.0.1": false, ":8081": false} {
		if Loopback(addr) != want {
			t.Errorf("Loopback(%q)", addr)
		}
	}
}

func second[T any](_ T, err error) error { return err }

// listener fails Accept with fail (nil: it accepts) and records Close.
type listener struct {
	net.Listener
	fail   error
	closed bool
}

func (l *listener) Accept() (net.Conn, error) {
	if l.fail != nil {
		return nil, l.fail
	}
	return l.Listener.Accept()
}

func (l *listener) Close() error {
	l.closed = true
	return l.Listener.Close()
}

// TestHost: the API runs over TLS and the probes over plain HTTP until Shutdown; the server's own error lines, which
// can name client addresses, are replaced.
func TestHost(t *testing.T) {
	cert, key := writeCert(t, t.TempDir(), 1)
	conf, err := ServerTLS(cert, key)
	ok(t, err)
	var stopped atomic.Bool
	var logs, stderr bytes.Buffer
	h, err := Start(Config{API: "127.0.0.1:0", TLS: conf, Health: "127.0.0.1:0",
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "api") }),
		Probes: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/readyz" && stopped.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
			}
		}), Logger: slog.New(slog.NewJSONHandler(&logs, nil))})
	ok(t, err)
	roots, err := Roots(cert)
	ok(t, err)
	res, err := (&http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}}).Get("https://" + h.API)
	ok(t, err)
	b, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if string(b) != "api" {
		t.Fatalf("%q", b)
	}
	if _, err := http.Get("https://" + h.API); err == nil { // a handshake error on the server
		t.Fatal("unknown certificate accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	check := func(addr, probe string, want int, msg string) {
		t.Helper()
		stderr.Reset()
		if code := Healthcheck(context.Background(), addr, probe, &stderr); code != want ||
			!strings.HasPrefix(stderr.String(), msg) || (msg == "") != (stderr.Len() == 0) {
			t.Fatalf("%s %s: %d %q", addr, probe, code, stderr.String())
		}
	}
	check(h.Health, "live", 0, "")
	check(h.Health, "ready", 0, "")
	check(h.Health, "x", 2, "")
	stopped.Store(true)
	check(h.Health, "ready", 1, "healthcheck: status 503\n")
	check("127.0.0.1:1 x", "live", 1, "healthcheck: parse")
	cancel()
	ok(t, h.Wait(ctx))
	ok(t, h.Shutdown())
	check(h.Health, "live", 1, "healthcheck: Get")
	if s := logs.String(); strings.Contains(s, "127.0.0.1") || !strings.Contains(s, "details withheld") {
		t.Fatalf("log %q", s)
	}
}

// TestListeners: a listener that does not open closes the other one; one that stops accepting ends Wait; without a TLS
// configuration the API is plain HTTP.
func TestListeners(t *testing.T) {
	busy := errors.New("busy")
	var opened []*listener
	conf := func(failAt int, accept error) Config {
		opened = nil
		return Config{API: "127.0.0.1:0", Health: "127.0.0.1:0", Logger: slog.New(slog.DiscardHandler),
			Listen: func(network, addr string) (net.Listener, error) {
				if len(opened) == failAt {
					return nil, busy
				}
				l, err := net.Listen(network, addr)
				opened = append(opened, &listener{Listener: l, fail: accept})
				return opened[len(opened)-1], err
			}}
	}
	_, err := Start(conf(0, nil))
	want(t, err, busy)
	_, err = Start(conf(1, nil))
	want(t, err, busy)
	if !opened[0].closed {
		t.Fatal("API listener left open")
	}
	h, err := Start(conf(-1, busy))
	ok(t, err)
	want(t, h.Wait(context.Background()), busy)
	ok(t, h.Shutdown())
	h, err = Start(conf(-1, nil))
	ok(t, err)
	res, err := http.Get("http://" + h.API) // no TLS configuration: plain HTTP
	ok(t, err)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusNotFound { // a TLS listener answers 400
		t.Fatal(res.Status)
	}
	ok(t, h.Shutdown())
}
