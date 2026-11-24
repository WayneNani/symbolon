package e2e_test

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"mime/quotedprintable"
	"net"
	"net/textproto"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/requestlink"
	"github.com/WayneNani/symbolon/core/sharelink"
	"github.com/WayneNani/symbolon/server/internal/mailer"
	"github.com/WayneNani/symbolon/server/internal/store"
)

// testSMTP is a submission server for the end-to-end test: STARTTLS required by the mailer, every message kept in
// memory. No mail leaves the test.
type testSMTP struct {
	ln    net.Listener
	tls   *tls.Config
	roots *x509.CertPool
	mu    sync.Mutex
	mails []smtpMail
}

type smtpMail struct{ to, data string }

func newTestSMTP(t *testing.T) *testSMTP {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ok(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "smtp.example.org"},
		DNSNames: []string{"smtp.example.org"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	ok(t, err)
	cert, err := x509.ParseCertificate(der)
	ok(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	ok(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	s := &testSMTP{ln: ln, roots: roots, tls: &tls.Config{MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s
}

func (s *testSMTP) serve(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	tp := textproto.NewConn(conn)
	secure := false
	var to string
	_ = tp.PrintfLine("220 test ESMTP")
	for {
		line, err := tp.ReadLine()
		if err != nil {
			return
		}
		switch cmd := strings.ToUpper(strings.SplitN(line, " ", 2)[0]); cmd {
		case "EHLO":
			if !secure {
				_ = tp.PrintfLine("250-test")
				_ = tp.PrintfLine("250 STARTTLS")
				continue
			}
			_ = tp.PrintfLine("250 test")
		case "STARTTLS":
			_ = tp.PrintfLine("220 go ahead")
			tc := tls.Server(conn, s.tls)
			if tc.Handshake() != nil {
				return
			}
			conn, secure, tp = tc, true, textproto.NewConn(tc)
		case "MAIL":
			if !secure {
				_ = tp.PrintfLine("530 TLS first")
				continue
			}
			_ = tp.PrintfLine("250 ok")
		case "RCPT":
			to = strings.Trim(strings.TrimPrefix(line, "RCPT TO:"), "<>")
			_ = tp.PrintfLine("250 ok")
		case "DATA":
			_ = tp.PrintfLine("354 go ahead")
			data, _ := io.ReadAll(bufio.NewReader(tp.DotReader()))
			s.mu.Lock()
			s.mails = append(s.mails, smtpMail{to: to, data: string(data)})
			s.mu.Unlock()
			_ = tp.PrintfLine("250 queued")
		case "QUIT":
			_ = tp.PrintfLine("221 bye")
			return
		default:
			_ = tp.PrintfLine("502 unknown")
		}
	}
}

func (s *testSMTP) sender() mailer.Sender {
	return mailer.NewSMTP(mailer.SMTPConfig{Host: "smtp.example.org", Port: 587, RootCAs: s.roots, HELO: "example.org",
		Timeout: 5 * time.Second, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, s.ln.Addr().String())
		}})
}

var mailedCode = regexp.MustCompile(`Your confirmation code: ([0-9]{6})`)

// lastCode returns the code of the newest mail to address.
func (s *testSMTP) lastCode(t *testing.T, address string) string {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := len(s.mails) - 1; i >= 0; i-- {
		if s.mails[i].to != address {
			continue
		}
		_, body, _ := strings.Cut(s.mails[i].data, "\n\n")
		plain, err := io.ReadAll(quotedprintable.NewReader(strings.NewReader(body)))
		ok(t, err)
		m := mailedCode.FindStringSubmatch(string(plain))
		if m == nil {
			t.Fatalf("no code in %q", plain)
		}
		return m[1]
	}
	t.Fatalf("no mail to %s", address)
	return ""
}

// TestMailConfirmationEndToEnd: a device creates a share link and a request link with email over TLS and Postgres;
// the recipient asks for a code; the separate mailer (role app_mailer) claims the job, opens the sealed address and
// submits the fixed template over SMTP with STARTTLS to a test server; the code from that mail opens the share and
// lets the submitter submit; without it the server refuses (spec/18 §10).
func TestMailConfirmationEndToEnd(t *testing.T) {
	w := newWorld(t)
	alice := w.newAccount("alice")
	smtp := newTestSMTP(t)
	mst, err := store.Open(w.ctx, w.db.MailerURL, false)
	ok(t, err)
	t.Cleanup(mst.Close)
	m, err := mailer.New(mailer.Config{Origin: w.url, From: "symbolon@example.org"}, smtp.sender())
	ok(t, err)
	deliver := func() {
		t.Helper()
		counts, err := m.Once(w.ctx, mst)
		ok(t, err)
		if counts[store.MailSent] != 1 || len(counts) != 1 {
			t.Fatalf("mailer outcomes %v", counts)
		}
	}

	now := uint64(time.Now().Unix())
	content := sharelink.Content{Title: "Router web-01", Fields: []sharelink.Field{{Name: "password", Value: "correct horse", Concealed: true}}}
	s, err := sharelink.Create(content, sharelink.Options{Password: "call me", Created: now, Expires: now + 3600,
		MaxViews: 2, Email: "Jo@Example.NET"})
	ok(t, err)
	ok(t, alice.s.CreateShareLink(w.ctx, s.Link.ID, s.Meta, s.Blob, s.Verifier[:], s.Mail))

	recipient := w.cl.Anonymous()
	l, err := sharelink.ParseFragment(s.Link.Fragment())
	ok(t, err)
	o, err := sharelink.NewOpener(l, "call me")
	ok(t, err)
	if _, _, err := recipient.OpenShareLink(w.ctx, l.ID, o.Access(), ""); !errors.Is(err, client.ErrUnauthenticated) {
		t.Fatalf("open without code: %v", err)
	}
	ok(t, recipient.SendShareLinkCode(w.ctx, l.ID, o.Access(), o.MailKey()))
	deliver()
	code := smtp.lastCode(t, "Jo@example.net")
	meta, blob, err := recipient.OpenShareLink(w.ctx, l.ID, o.Access(), code)
	ok(t, err)
	got, _, err := o.Open(meta, blob)
	ok(t, err)
	if got.Fields[0].Value != "correct horse" {
		t.Fatalf("content %+v", got)
	}
	if _, _, err := recipient.OpenShareLink(w.ctx, l.ID, o.Access(), code); !errors.Is(err, client.ErrUnauthenticated) {
		t.Fatalf("second view with the used code: %v", err)
	}
	links, err := alice.s.ListShareLinks(w.ctx)
	ok(t, err)
	if !links[0].Email || links[0].CodesSent != 1 {
		t.Fatalf("owner's list %+v", links[0])
	}

	// request link: the code opens the form and is sent with the submission
	owner := requestlink.Owner{Account: alice.d.Log().Account(), AK: alice.d.AK(), Epoch: alice.d.AKEpoch()}
	r, err := requestlink.Create(requestlink.Options{Purpose: "API-Schlüssel", Fields: []requestlink.Field{{Name: "Schlüssel"}},
		Created: now, Expires: now + 3600, MaxSubmissions: 1, Vault: alice.vault, Email: "ann@example.org"}, owner)
	ok(t, err)
	ok(t, alice.s.CreateRequestLink(w.ctx, r.Link.ID, r.Terms, r.Blob, r.Verifier[:], r.State, r.Mail))
	sub, err := requestlink.NewSubmitter(r.Link, "")
	ok(t, err)
	ok(t, recipient.SendRequestLinkCode(w.ctx, r.Link.ID, sub.Access(), sub.MailKey()))
	deliver()
	rcode := smtp.lastCode(t, "ann@example.org")
	terms, rblob, err := recipient.OpenRequestLink(w.ctx, r.Link.ID, sub.Access(), rcode)
	ok(t, err)
	_, _, err = sub.Open(terms, rblob)
	ok(t, err)
	enc, ct, err := sub.Seal([]string{"geheim"})
	ok(t, err)
	if err := recipient.SubmitRequestLink(w.ctx, r.Link.ID, sub.Access(), "", enc, ct); !errors.Is(err, client.ErrUnauthenticated) {
		t.Fatalf("submission without code: %v", err)
	}
	ok(t, recipient.SubmitRequestLink(w.ctx, r.Link.ID, sub.Access(), rcode, enc, ct))
	_, subs, err := alice.s.RequestInbox(w.ctx, r.Link.ID)
	ok(t, err)
	if len(subs) != 1 {
		t.Fatalf("inbox %+v", subs)
	}
	// every queued secret is gone after the reports
	var left int
	ok(t, w.db.Admin.QueryRow(w.ctx, "select count(*) from app.mail_jobs where sealed is not null").Scan(&left))
	if left != 0 {
		t.Fatalf("%d jobs keep their secrets", left)
	}
}
