package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/server/internal/testdb"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func files(m map[string]string) func(string) ([]byte, error) {
	return func(p string) ([]byte, error) {
		v, ok := m[p]
		if !ok {
			return nil, errors.New("no such file")
		}
		return []byte(v), nil
	}
}

func base() map[string]string {
	return map[string]string{"SYMBOLON_MAILER_DATABASE_URL": "postgres://x", "SYMBOLON_ORIGIN": "https://vault.example.org",
		"SYMBOLON_MAILER_FROM": "symbolon@example.org", "SYMBOLON_MAILER_SMTP_HOST": "smtp.example.org"}
}

func caPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"}, IsCA: true,
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestLoadConfig(t *testing.T) {
	c, err := loadConfig(env(base()), files(nil))
	if err != nil {
		t.Fatal(err)
	}
	if c.smtp.Port != 587 || c.smtp.Implicit || c.smtp.User != "" || c.smtp.HELO != "example.org" ||
		c.mailer.PerHour != 100 || c.insecureDB || c.smtp.RootCAs != nil {
		t.Fatalf("defaults %+v", c)
	}
	ca := caPEM(t)
	cases := []struct {
		name  string
		set   map[string]string
		files map[string]string
		check func(config) bool
		err   string
	}{
		{"no database", map[string]string{"SYMBOLON_MAILER_DATABASE_URL": ""}, nil, nil, "SYMBOLON_MAILER_DATABASE_URL"},
		{"bad limit", map[string]string{"SYMBOLON_MAILER_PER_HOUR": "many"}, nil, nil, "SYMBOLON_MAILER_PER_HOUR"},
		{"zero limit", map[string]string{"SYMBOLON_MAILER_PER_HOUR": "0"}, nil, nil, "SYMBOLON_MAILER_PER_HOUR"},
		{"limit", map[string]string{"SYMBOLON_MAILER_PER_HOUR": "7"}, nil, func(c config) bool { return c.mailer.PerHour == 7 }, ""},
		{"no host", map[string]string{"SYMBOLON_MAILER_SMTP_HOST": ""}, nil, nil, "SYMBOLON_MAILER_SMTP_HOST"},
		{"host with port", map[string]string{"SYMBOLON_MAILER_SMTP_HOST": "smtp.example.org:25"}, nil, nil, "SYMBOLON_MAILER_SMTP_HOST"},
		{"bad port", map[string]string{"SYMBOLON_MAILER_SMTP_PORT": "x"}, nil, nil, "SYMBOLON_MAILER_SMTP_PORT"},
		{"port too large", map[string]string{"SYMBOLON_MAILER_SMTP_PORT": "65536"}, nil, nil, "SYMBOLON_MAILER_SMTP_PORT"},
		{"port 465 is implicit", map[string]string{"SYMBOLON_MAILER_SMTP_PORT": "465"}, nil,
			func(c config) bool { return c.smtp.Implicit && c.smtp.Port == 465 }, ""},
		{"explicit implicit", map[string]string{"SYMBOLON_MAILER_SMTP_TLS": "implicit"}, nil,
			func(c config) bool { return c.smtp.Implicit }, ""},
		{"explicit starttls on 465", map[string]string{"SYMBOLON_MAILER_SMTP_PORT": "465", "SYMBOLON_MAILER_SMTP_TLS": "starttls"}, nil,
			func(c config) bool { return !c.smtp.Implicit }, ""},
		{"bad tls mode", map[string]string{"SYMBOLON_MAILER_SMTP_TLS": "none"}, nil, nil, "SYMBOLON_MAILER_SMTP_TLS"},
		{"user without password file", map[string]string{"SYMBOLON_MAILER_SMTP_USER": "u"}, nil, nil, "PASSWORD_FILE"},
		{"unreadable password file", map[string]string{"SYMBOLON_MAILER_SMTP_USER": "u", "SYMBOLON_MAILER_SMTP_PASSWORD_FILE": "/pw"},
			nil, nil, "unreadable"},
		{"empty password file", map[string]string{"SYMBOLON_MAILER_SMTP_USER": "u", "SYMBOLON_MAILER_SMTP_PASSWORD_FILE": "/pw"},
			map[string]string{"/pw": "\n"}, nil, "empty"},
		{"password", map[string]string{"SYMBOLON_MAILER_SMTP_USER": "u", "SYMBOLON_MAILER_SMTP_PASSWORD_FILE": "/pw"},
			map[string]string{"/pw": "s3cret\r\n"}, func(c config) bool { return c.smtp.Password == "s3cret" && c.smtp.User == "u" }, ""},
		{"unreadable CA", map[string]string{"SYMBOLON_MAILER_SMTP_CA": "/ca"}, nil, nil, "SYMBOLON_MAILER_SMTP_CA"},
		{"CA without certificate", map[string]string{"SYMBOLON_MAILER_SMTP_CA": "/ca"}, map[string]string{"/ca": "junk"}, nil, "no certificate"},
		{"CA", map[string]string{"SYMBOLON_MAILER_SMTP_CA": "/ca"}, map[string]string{"/ca": ca},
			func(c config) bool { return c.smtp.RootCAs != nil }, ""},
		{"insecure database", map[string]string{"SYMBOLON_INSECURE_DB": "true"}, nil, func(c config) bool { return c.insecureDB }, ""},
	}
	for _, tc := range cases {
		m := base()
		for k, v := range tc.set {
			m[k] = v
		}
		c, err := loadConfig(env(m), files(tc.files))
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("%s: %v", tc.name, err)
			}
			if err != nil && strings.Contains(err.Error(), "s3cret") {
				t.Errorf("%s: the password reached the error", tc.name)
			}
			continue
		}
		if err != nil || !tc.check(c) {
			t.Errorf("%s: %+v %v", tc.name, c, err)
		}
	}
}

func TestRealMain(t *testing.T) {
	var stderr bytes.Buffer
	if code := realMain(context.Background(), env(map[string]string{}), files(nil), &stderr, nil); code != 1 ||
		!strings.Contains(stderr.String(), "SYMBOLON_MAILER_DATABASE_URL") {
		t.Fatalf("missing configuration: %d %q", code, stderr.String())
	}
	for k, v := range map[string]string{"SYMBOLON_ORIGIN": "http://vault.example.org", "SYMBOLON_MAILER_FROM": "symbolon"} {
		m := base()
		m[k] = v
		stderr.Reset()
		if code := realMain(context.Background(), env(m), files(nil), &stderr, nil); code != 1 ||
			!strings.Contains(stderr.String(), "invalid configuration") {
			t.Fatalf("%s: %d %q", k, code, stderr.String())
		}
	}
	m := base()
	m["SYMBOLON_MAILER_DATABASE_URL"] = "postgres://u@127.0.0.1:1/x?sslmode=disable"
	if code := realMain(context.Background(), env(m), files(nil), &stderr, nil); code != 1 {
		t.Fatalf("database without verify-full: %d", code)
	}
	m["SYMBOLON_INSECURE_DB"] = "true"
	stderr.Reset()
	if code := realMain(context.Background(), env(m), files(nil), &stderr, nil); code != 1 || !strings.Contains(stderr.String(), "database") {
		t.Fatalf("unreachable database: %d %q", code, stderr.String())
	}
}

// TestRunAsMailer: the mailer connects as app_mailer, claims (nothing queued) on every tick and stops with ctx.
func TestRunAsMailer(t *testing.T) {
	db := testdb.New(t)
	m := base()
	m["SYMBOLON_MAILER_DATABASE_URL"] = db.MailerURL
	m["SYMBOLON_INSECURE_DB"] = "true"
	ctx, cancel := context.WithCancel(context.Background())
	ticks := make(chan time.Time)
	done := make(chan int, 1)
	var stderr bytes.Buffer
	go func() { done <- realMain(ctx, env(m), files(nil), &stderr, ticks) }()
	ticks <- time.Now()
	ticks <- time.Now()
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	// the second tick is received only after the first claim returned; the cancellation may cut the second one
	if !strings.Contains(stderr.String(), "mailer running") || strings.Contains(stderr.String(), "forbidden") {
		t.Fatalf("log %q", stderr.String())
	}
	// with the runtime role the claim is refused and logged
	m["SYMBOLON_MAILER_DATABASE_URL"] = db.AppURL
	ctx, cancel = context.WithCancel(context.Background())
	stderr.Reset()
	go func() { done <- realMain(ctx, env(m), files(nil), &stderr, ticks) }()
	ticks <- time.Now()
	ticks <- time.Now() // received after the first claim was refused and logged
	cancel()
	<-done
	if !strings.Contains(stderr.String(), "forbidden") {
		t.Fatalf("log %q", stderr.String())
	}
}

func TestNumber(t *testing.T) {
	if n, err := number("", 9); n != 9 || err != nil {
		t.Fatal(n, err)
	}
	if _, err := number("-1", 9); err == nil {
		t.Fatal("negative accepted")
	}
}
