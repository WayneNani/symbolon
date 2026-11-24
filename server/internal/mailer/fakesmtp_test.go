package mailer

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"io"
	"math/big"
	"net"
	"net/textproto"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeSMTP is a submission server for tests: STARTTLS and AUTH PLAIN on request, implicit TLS, configurable replies
// per command. It records what it receives. No mail leaves the test.
type fakeSMTP struct {
	t        *testing.T
	ln       net.Listener
	tls      *tls.Config
	roots    *x509.CertPool
	startTLS bool
	implicit bool
	auth     bool
	user     string
	pass     string
	replies  map[string]string // command (upper case) -> reply that replaces the normal one
	greeting string

	once sync.Once // starts the accept loop at the first dial, after the test configured the server
	mu   sync.Mutex
	msgs []received
}

type received struct {
	from, to, data string
	tls, authed    bool
}

// testCert returns a self-signed certificate for host and a pool that trusts it.
func testCert(t *testing.T, host string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

const smtpHost = "smtp.example.org"

func newFakeSMTP(t *testing.T) *fakeSMTP {
	t.Helper()
	cert, pool := testCert(t, smtpHost)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSMTP{t: t, ln: ln, roots: pool, startTLS: true, replies: map[string]string{},
		greeting: "220 fake ESMTP", tls: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}}
	t.Cleanup(func() { _ = ln.Close() })
	return f
}

func (f *fakeSMTP) accept() {
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		go f.serve(c)
	}
}

// config returns an SMTPConfig that reaches this server under smtpHost.
func (f *fakeSMTP) config() SMTPConfig {
	return SMTPConfig{Host: smtpHost, Port: 587, Implicit: f.implicit, RootCAs: f.roots, HELO: "example.org",
		Timeout: 5 * time.Second, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			f.once.Do(func() { go f.accept() })
			var d net.Dialer
			return d.DialContext(ctx, network, f.ln.Addr().String())
		}}
}

func (f *fakeSMTP) messages() []received {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]received(nil), f.msgs...)
}

func (f *fakeSMTP) serve(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	secure := false
	if f.implicit {
		tc := tls.Server(conn, f.tls)
		if tc.Handshake() != nil {
			return
		}
		conn, secure = tc, true
	}
	tp := textproto.NewConn(conn)
	reply := func(s string) bool { return tp.PrintfLine("%s", s) == nil }
	if !reply(f.greeting) {
		return
	}
	var cur received
	authed := false
	for {
		line, err := tp.ReadLine()
		if err != nil {
			return
		}
		cmd := strings.ToUpper(strings.SplitN(line, " ", 2)[0])
		if r, ok := f.replies[cmd]; ok {
			if !reply(r) || cmd == "QUIT" {
				return
			}
			continue
		}
		switch cmd {
		case "EHLO":
			lines := []string{"250-fake"}
			if f.startTLS && !secure {
				lines = append(lines, "250-STARTTLS")
			}
			if f.auth && secure {
				lines = append(lines, "250-AUTH PLAIN")
			}
			lines = append(lines, "250 8BITMIME")
			for _, l := range lines {
				reply(l)
			}
		case "STARTTLS":
			reply("220 go ahead")
			tc := tls.Server(conn, f.tls)
			if tc.Handshake() != nil {
				return
			}
			conn, secure = tc, true
			tp = textproto.NewConn(conn)
			reply = func(s string) bool { return tp.PrintfLine("%s", s) == nil }
		case "AUTH":
			parts := strings.Fields(line)
			raw, _ := base64.StdEncoding.DecodeString(parts[len(parts)-1])
			if string(raw) == "\x00"+f.user+"\x00"+f.pass {
				authed = true
				reply("235 ok")
			} else {
				reply("535 bad credentials")
			}
		case "MAIL":
			cur = received{from: strings.TrimSuffix(strings.TrimPrefix(line[len("MAIL FROM:"):], "<"), ">"), tls: secure,
				authed: authed}
			if i := strings.Index(cur.from, ">"); i >= 0 {
				cur.from = cur.from[:i]
			}
			reply("250 ok")
		case "RCPT":
			cur.to = strings.TrimSuffix(strings.TrimPrefix(line[len("RCPT TO:"):], "<"), ">")
			reply("250 ok")
		case "DATA":
			reply("354 go ahead")
			data, _ := io.ReadAll(bufio.NewReader(tp.DotReader()))
			cur.data = string(data)
			f.mu.Lock()
			f.msgs = append(f.msgs, cur)
			f.mu.Unlock()
			reply("250 queued")
		case "QUIT":
			reply("221 bye")
			return
		default:
			reply("502 unknown")
		}
	}
}
