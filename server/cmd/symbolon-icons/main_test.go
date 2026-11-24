package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

// lockedBuffer is a log sink the server goroutine and the test share; it signals each write.
type lockedBuffer struct {
	mu    sync.Mutex
	b     bytes.Buffer
	wrote chan struct{}
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	select {
	case l.wrote <- struct{}{}:
	default:
	}
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func TestRun(t *testing.T) {
	statsEvery = 20 * time.Millisecond
	t.Cleanup(func() { statsEvery = time.Hour })
	ctx, cancel := context.WithCancel(context.Background())
	logs := &lockedBuffer{wrote: make(chan struct{}, 1)}
	addrs := make(chan string, 1)
	done := make(chan int, 1)
	go func() {
		done <- realMain(ctx, nil, env(map[string]string{"SYMBOLON_ICONS_LISTEN_ADDR": "127.0.0.1:0",
			"SYMBOLON_ICONS_TRUSTED_PROXIES": "10.0.0.0/8", "SYMBOLON_ICONS_ALLOW_PRIVATE": "true"}), logs,
			func(a string) { addrs <- a })
	}()
	addr := <-addrs
	var stderr bytes.Buffer
	if code := realMain(context.Background(), []string{"healthcheck"},
		env(map[string]string{"SYMBOLON_ICONS_LISTEN_ADDR": addr}), &stderr, nil); code != 0 {
		t.Fatal(stderr.String())
	}
	_, port, _ := net.SplitHostPort(addr)
	if code := healthcheck(context.Background(), "0.0.0.0:"+port, &stderr); code != 0 {
		t.Fatal("unspecified host", stderr.String())
	}
	if code := healthcheck(context.Background(), "localhost:"+port, &stderr); code != 0 {
		t.Fatal("host name", stderr.String())
	}
	resp, err := http.Post("http://"+addr+"/v1/icons", "application/cbor", strings.NewReader("x"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatal(resp.StatusCode)
	}
	for !strings.Contains(logs.String(), "icon service counters") {
		<-logs.wrote
	}
	cancel()
	if code := <-done; code != 0 {
		t.Fatal(logs.String())
	}
	out := logs.String()
	if !strings.Contains(out, "allow_private\":true") {
		t.Fatal(out)
	}
}

func TestConfigErrors(t *testing.T) {
	for name, m := range map[string]map[string]string{
		"proxies":        {"SYMBOLON_ICONS_TRUSTED_PROXIES": "not-a-cidr/x"},
		"private public": {"SYMBOLON_ICONS_LISTEN_ADDR": "0.0.0.0:0", "SYMBOLON_ICONS_ALLOW_PRIVATE": "true"},
		"private name":   {"SYMBOLON_ICONS_LISTEN_ADDR": "localhost:0", "SYMBOLON_ICONS_ALLOW_PRIVATE": "true"},
		"private bad":    {"SYMBOLON_ICONS_LISTEN_ADDR": "nope", "SYMBOLON_ICONS_ALLOW_PRIVATE": "true"},
		"listen":         {"SYMBOLON_ICONS_LISTEN_ADDR": "256.0.0.1:0"},
	} {
		var logs bytes.Buffer
		if code := realMain(context.Background(), nil, env(m), &logs, func(string) {}); code != 1 {
			t.Errorf("%s: %d", name, code)
		}
	}
	if allow, err := allowFor(env(nil), defaultListen); allow != nil || err != nil {
		t.Fatal("private allowed by default")
	}
	if listenAddr(env(nil)) != defaultListen {
		t.Fatal("default listen")
	}
}

func TestHealthcheckFailures(t *testing.T) {
	var stderr bytes.Buffer
	if healthcheck(context.Background(), "no-port", &stderr) != 1 {
		t.Fatal("bad address")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	if healthcheck(context.Background(), addr, &stderr) != 1 {
		t.Fatal("nothing listening")
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}), ReadHeaderTimeout: time.Second}
	ln, err = net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	if healthcheck(context.Background(), ln.Addr().String(), &stderr) != 1 {
		t.Fatal("status")
	}
}

func TestQuietWriter(t *testing.T) {
	var b bytes.Buffer
	q := quietWriter{slog.New(slog.NewTextHandler(&b, nil))}
	n, err := io.WriteString(q, "http: TLS handshake error from 198.51.100.4:1234: EOF")
	if err != nil || n == 0 || strings.Contains(b.String(), "198.51.100.4") || !strings.Contains(b.String(), "withheld") {
		t.Fatal(b.String())
	}
}
