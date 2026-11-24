// Command symbolon-mailer sends the code mails of the optional email confirmation of share and request links
// (spec/18 §10, MC-10…MC-16). It is not part of the API server: it runs in its own container or unit, connects to
// Postgres as the role app_mailer (which can only claim queued jobs and report them) and to exactly one submission
// server over SMTP with TLS required. It listens on nothing. Off unless installed; the API server needs
// SYMBOLON_MAIL_CONFIRM=on as well.
//
// Configuration (environment; the SMTP password only from a file, for example a Podman secret):
//
//	SYMBOLON_MAILER_DATABASE_URL   role app_mailer, sslmode=verify-full (required)
//	SYMBOLON_INSECURE_DB           "true" allows a database URL without verify-full (local development only)
//	SYMBOLON_ORIGIN                public origin of the server, e.g. https://vault.example.org (required; in the mail)
//	SYMBOLON_MAILER_FROM           sender address at the operator's domain, e.g. symbolon@example.org (required)
//	SYMBOLON_MAILER_SMTP_HOST      submission server; its certificate must be valid for this name (required)
//	SYMBOLON_MAILER_SMTP_PORT      default 587 (STARTTLS); 465 means implicit TLS
//	SYMBOLON_MAILER_SMTP_TLS       "starttls" or "implicit"; default by port (465 implicit, otherwise starttls)
//	SYMBOLON_MAILER_SMTP_USER      user for AUTH PLAIN inside TLS; empty: no AUTH
//	SYMBOLON_MAILER_SMTP_PASSWORD_FILE  file with the password (required with a user; trailing newline removed)
//	SYMBOLON_MAILER_SMTP_CA        PEM file with the CA certificates to trust instead of the system roots
//	SYMBOLON_MAILER_PER_HOUR       global limit of mails per hour (MC-13), default 100
package main

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/WayneNani/symbolon/core/mailconfirm"
	"github.com/WayneNani/symbolon/server/internal/mailer"
	"github.com/WayneNani/symbolon/server/internal/store"
	"github.com/WayneNani/symbolon/server/internal/telemetry"
)

// tick is how often the mailer claims queued jobs (a code arrives within a few seconds).
const tick = 2 * time.Second

func main() {
	t := time.NewTicker(tick)
	os.Exit(realMain(context.Background(), os.Getenv, os.ReadFile, os.Stderr, t.C))
}

// realMain runs the mailer and returns the exit code; it claims queued jobs on every tick.
func realMain(ctx context.Context, getenv func(string) string, readFile func(string) ([]byte, error), stderr io.Writer,
	ticks <-chan time.Time) int {
	log := telemetry.NewLogger(stderr)
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, getenv, readFile, log, ticks); err != nil {
		log.Error("mailer stopped", "err", err)
		return 1
	}
	return 0
}

type config struct {
	dbURL      string
	insecureDB bool
	mailer     mailer.Config
	smtp       mailer.SMTPConfig
}

var errConfig = errors.New("configuration")

// loadConfig reads and checks the environment. Errors name the variable, never its value.
func loadConfig(getenv func(string) string, readFile func(string) ([]byte, error)) (config, error) {
	c := config{dbURL: getenv("SYMBOLON_MAILER_DATABASE_URL"), insecureDB: getenv("SYMBOLON_INSECURE_DB") == "true"}
	if c.dbURL == "" {
		return c, fmt.Errorf("%w: SYMBOLON_MAILER_DATABASE_URL is required", errConfig)
	}
	// SYMBOLON_ORIGIN and SYMBOLON_MAILER_FROM are checked by mailer.New.
	c.mailer = mailer.Config{Origin: getenv("SYMBOLON_ORIGIN"), From: getenv("SYMBOLON_MAILER_FROM")}
	perHour, err := number(getenv("SYMBOLON_MAILER_PER_HOUR"), mailer.DefaultPerHour)
	if err != nil {
		return c, fmt.Errorf("%w: SYMBOLON_MAILER_PER_HOUR must be a positive number", errConfig)
	}
	c.mailer.PerHour = perHour
	if c.smtp, err = smtpConfig(getenv, readFile, c.mailer.From); err != nil {
		return c, err
	}
	return c, nil
}

// smtpConfig reads the submission server (MC-14).
func smtpConfig(getenv func(string) string, readFile func(string) ([]byte, error), from string) (mailer.SMTPConfig, error) {
	s := mailer.SMTPConfig{Host: getenv("SYMBOLON_MAILER_SMTP_HOST"), User: getenv("SYMBOLON_MAILER_SMTP_USER"),
		HELO: from[strings.LastIndexByte(from, '@')+1:]} // "" without an @: mailer.New refuses the sender
	if mailconfirm.CheckAddress("x@"+s.Host) != nil {
		return s, fmt.Errorf("%w: SYMBOLON_MAILER_SMTP_HOST must be a host name", errConfig)
	}
	port, err := number(getenv("SYMBOLON_MAILER_SMTP_PORT"), 587)
	if err != nil {
		return s, fmt.Errorf("%w: SYMBOLON_MAILER_SMTP_PORT must be a port", errConfig)
	}
	if port > 65535 {
		return s, fmt.Errorf("%w: SYMBOLON_MAILER_SMTP_PORT must be a port", errConfig)
	}
	s.Port = port
	switch getenv("SYMBOLON_MAILER_SMTP_TLS") {
	case "":
		s.Implicit = port == 465
	case "implicit":
		s.Implicit = true
	case "starttls":
	default:
		return s, fmt.Errorf(`%w: SYMBOLON_MAILER_SMTP_TLS must be "starttls" or "implicit"`, errConfig)
	}
	if s.User != "" {
		pw, err := secretFile(readFile, getenv("SYMBOLON_MAILER_SMTP_PASSWORD_FILE"))
		if err != nil {
			return s, fmt.Errorf("%w: SYMBOLON_MAILER_SMTP_PASSWORD_FILE: %w", errConfig, err)
		}
		s.Password = pw
	}
	if ca := getenv("SYMBOLON_MAILER_SMTP_CA"); ca != "" {
		pem, err := readFile(ca)
		if err != nil {
			return s, fmt.Errorf("%w: SYMBOLON_MAILER_SMTP_CA: %w", errConfig, err)
		}
		s.RootCAs = x509.NewCertPool()
		if !s.RootCAs.AppendCertsFromPEM(pem) {
			return s, fmt.Errorf("%w: SYMBOLON_MAILER_SMTP_CA has no certificate", errConfig)
		}
	}
	return s, nil
}

// secretFile reads a password file; the value never appears in an error.
func secretFile(readFile func(string) ([]byte, error), path string) (string, error) {
	if path == "" {
		return "", errors.New("required with a user")
	}
	b, err := readFile(path)
	if err != nil {
		return "", errors.New("unreadable")
	}
	pw := strings.TrimRight(string(b), "\r\n")
	if pw == "" {
		return "", errors.New("empty")
	}
	return pw, nil
}

// number reads a positive decimal; "" is def.
func number(v string, def int) (int, error) {
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, err
	}
	if n < 1 {
		return 0, errConfig
	}
	return n, nil
}

func run(ctx context.Context, getenv func(string) string, readFile func(string) ([]byte, error), log *slog.Logger,
	ticks <-chan time.Time) error {
	cfg, err := loadConfig(getenv, readFile)
	if err != nil {
		return err
	}
	cfg.mailer.Log = log
	m, err := mailer.New(cfg.mailer, mailer.NewSMTP(cfg.smtp))
	if err != nil {
		return err
	}
	st, err := store.Open(ctx, cfg.dbURL, !cfg.insecureDB)
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	defer st.Close()
	log.InfoContext(ctx, "mailer running", "smtp_host", cfg.smtp.Host, "smtp_port", cfg.smtp.Port,
		"implicit_tls", cfg.smtp.Implicit, "auth", cfg.smtp.User != "", "per_hour", cfg.mailer.PerHour)
	m.Run(ctx, st, ticks)
	return nil
}
