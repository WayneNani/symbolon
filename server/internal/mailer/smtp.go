package mailer

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/smtp"
	"strconv"
	"time"
)

// SMTPConfig is the submission server (MC-14). The password exists only in the mailer's environment.
type SMTPConfig struct {
	// Host is the submission server's host name; the certificate must be valid for it.
	Host string
	// Port is the submission port (465 implicit TLS, 587 STARTTLS).
	Port int
	// Implicit selects TLS from the first byte (port 465); otherwise STARTTLS is required.
	Implicit bool
	// User and Password authenticate with AUTH PLAIN inside TLS; an empty User sends without AUTH.
	User, Password string
	// RootCAs verifies the server certificate; nil means the system roots.
	RootCAs *x509.CertPool
	// HELO is the name the mailer greets with (the domain of its sender address).
	HELO string
	// Timeout bounds one submission (dial to QUIT); zero means 30 s.
	Timeout time.Duration
	// Dial opens the TCP connection (tests); nil means a net.Dialer.
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
}

// SMTP submits messages over SMTP with TLS required: no plain-text fallback, TLS 1.2 or newer, the certificate
// verified for Host, AUTH only inside TLS.
type SMTP struct {
	cfg SMTPConfig
	tls *tls.Config
}

// Errors of a submission (the messages carry no address and no code).
var (
	ErrNoSTARTTLS = errors.New("mailer: the submission server does not offer STARTTLS")
	ErrNoAuth     = errors.New("mailer: the submission server does not offer AUTH")
)

// NewSMTP returns the sender for cfg.
func NewSMTP(cfg SMTPConfig) *SMTP {
	if cfg.Timeout == 0 {
		cfg.Timeout = 30 * time.Second
	}
	if cfg.Dial == nil {
		cfg.Dial = (&net.Dialer{Timeout: cfg.Timeout}).DialContext
	}
	return &SMTP{cfg: cfg, tls: &tls.Config{ServerName: cfg.Host, MinVersion: tls.VersionTLS12, RootCAs: cfg.RootCAs}}
}

// Send submits msg from from to to (one recipient).
func (s *SMTP) Send(ctx context.Context, from, to string, msg []byte) error {
	ctx, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
	defer cancel()
	conn, err := s.cfg.Dial(ctx, "tcp", net.JoinHostPort(s.cfg.Host, strconv.Itoa(s.cfg.Port)))
	if err != nil {
		return err
	}
	deadline, _ := ctx.Deadline() // set by WithTimeout above
	_ = conn.SetDeadline(deadline)
	if s.cfg.Implicit {
		tc := tls.Client(conn, s.tls)
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return err
		}
		conn = tc
	}
	c, err := smtp.NewClient(conn, s.cfg.Host)
	if err != nil {
		_ = conn.Close()
		return err
	}
	defer func() { _ = c.Close() }()
	if err := s.session(c, from, to, msg); err != nil {
		return err
	}
	return c.Quit()
}

// session runs the dialogue after the greeting: HELO, STARTTLS (required unless implicit), AUTH, the envelope and
// the data.
func (s *SMTP) session(c *smtp.Client, from, to string, msg []byte) error {
	if err := c.Hello(s.cfg.HELO); err != nil {
		return err
	}
	if !s.cfg.Implicit {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return ErrNoSTARTTLS
		}
		if err := c.StartTLS(s.tls); err != nil {
			return err
		}
	}
	if s.cfg.User != "" {
		if ok, _ := c.Extension("AUTH"); !ok {
			return ErrNoAuth
		}
		if err := c.Auth(smtp.PlainAuth("", s.cfg.User, s.cfg.Password, s.cfg.Host)); err != nil {
			return err
		}
	}
	if err := c.Mail(from); err != nil {
		return err
	}
	if err := c.Rcpt(to); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		return err
	}
	return w.Close()
}
