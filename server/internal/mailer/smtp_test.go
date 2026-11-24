package mailer

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"strings"
	"testing"
)

func send(t *testing.T, f *fakeSMTP, cfg SMTPConfig) error {
	t.Helper()
	return NewSMTP(cfg).Send(context.Background(), "symbolon@example.org", "jo@example.net",
		[]byte("Subject: x\r\n\r\nbody\r\n"))
}

// TestSMTPStartTLS: STARTTLS and AUTH PLAIN inside TLS (MC-14).
func TestSMTPStartTLS(t *testing.T) {
	f := newFakeSMTP(t)
	f.auth, f.user, f.pass = true, "mailer", "s3cret"
	cfg := f.config()
	cfg.User, cfg.Password = "mailer", "s3cret"
	if err := send(t, f, cfg); err != nil {
		t.Fatal(err)
	}
	m := f.messages()
	if len(m) != 1 || !m[0].tls || !m[0].authed || m[0].from != "symbolon@example.org" || m[0].to != "jo@example.net" ||
		!strings.Contains(m[0].data, "body") {
		t.Fatalf("received %+v", m)
	}
}

func TestSMTPImplicitTLS(t *testing.T) {
	f := newFakeSMTP(t)
	f.implicit, f.startTLS = true, false
	if err := send(t, f, f.config()); err != nil {
		t.Fatal(err)
	}
	if m := f.messages(); len(m) != 1 || !m[0].tls || m[0].authed {
		t.Fatalf("received %+v", m)
	}
}

// TestSMTPRefusals: no plain-text fallback, certificate checked, every refused step is an error and nothing is
// delivered.
func TestSMTPRefusals(t *testing.T) {
	cases := []struct {
		name  string
		setup func(f *fakeSMTP, cfg *SMTPConfig)
		want  error
	}{
		{"no STARTTLS offered", func(f *fakeSMTP, _ *SMTPConfig) { f.startTLS = false }, ErrNoSTARTTLS},
		{"untrusted certificate", func(_ *fakeSMTP, cfg *SMTPConfig) { cfg.RootCAs = x509.NewCertPool() }, nil},
		{"wrong host name", func(_ *fakeSMTP, cfg *SMTPConfig) { cfg.Host = "other.example.org" }, nil},
		{"implicit TLS against plain text", func(_ *fakeSMTP, cfg *SMTPConfig) { cfg.Implicit = true }, nil},
		{"AUTH not offered", func(_ *fakeSMTP, cfg *SMTPConfig) { cfg.User, cfg.Password = "u", "p" }, ErrNoAuth},
		{"wrong password", func(f *fakeSMTP, cfg *SMTPConfig) {
			f.auth, f.user, f.pass = true, "u", "p"
			cfg.User, cfg.Password = "u", "x"
		}, nil},
		{"bad greeting", func(f *fakeSMTP, _ *SMTPConfig) { f.greeting = "554 go away" }, nil},
		{"EHLO and HELO refused", func(f *fakeSMTP, _ *SMTPConfig) { f.replies["EHLO"], f.replies["HELO"] = "550 no", "550 no" }, nil},
		{"STARTTLS refused", func(f *fakeSMTP, _ *SMTPConfig) { f.replies["STARTTLS"] = "454 not now" }, nil},
		{"sender refused", func(f *fakeSMTP, _ *SMTPConfig) { f.replies["MAIL"] = "550 no" }, nil},
		{"recipient refused", func(f *fakeSMTP, _ *SMTPConfig) { f.replies["RCPT"] = "550 no such user" }, nil},
		{"DATA refused", func(f *fakeSMTP, _ *SMTPConfig) { f.replies["DATA"] = "554 no" }, nil},
		{"QUIT answered wrongly", func(f *fakeSMTP, _ *SMTPConfig) { f.replies["QUIT"] = "500 what" }, nil},
		{"dial fails", func(_ *fakeSMTP, cfg *SMTPConfig) {
			cfg.Dial = func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("refused") }
		}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFakeSMTP(t)
			cfg := f.config()
			c.setup(f, &cfg)
			err := send(t, f, cfg)
			if err == nil {
				t.Fatal("submission succeeded")
			}
			if c.want != nil && !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
			if c.name != "QUIT answered wrongly" && len(f.messages()) != 0 {
				t.Fatal("a message was delivered")
			}
		})
	}
}

// TestSMTPDataRefusedAfterBody: the server refuses the message after the data (the final reply).
func TestSMTPDataRefusedAfterBody(t *testing.T) {
	f := newFakeSMTP(t)
	cfg := f.config()
	// a server that accepts DATA but answers the end of data with an error: the reply to "." is read by w.Close
	f.replies["DATA"] = "354 go ahead"
	if err := send(t, f, cfg); err == nil {
		t.Fatal("refused data accepted")
	}
}

func TestNewSMTPDefaults(t *testing.T) {
	s := NewSMTP(SMTPConfig{Host: smtpHost, Port: 465})
	if s.cfg.Timeout == 0 || s.cfg.Dial == nil || s.tls.ServerName != smtpHost || s.tls.MinVersion == 0 {
		t.Fatalf("defaults %+v", s.cfg)
	}
}
