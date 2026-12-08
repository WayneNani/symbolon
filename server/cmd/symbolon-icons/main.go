// Command symbolon-icons is the optional icon service of spec/19 §3 (AP 3.11): it answers POST /v1/icons with the
// re-encoded icons of the requested hosts and GET /healthz. It has no database, no accounts and no state on disk;
// TLS is terminated by the reverse proxy in front of it, on an origin of its own. It logs its configuration, its own
// errors without request details and, once an hour, aggregate counters; never a host or a client address (IC-30).
//
// "symbolon-icons healthcheck" asks a running service's /healthz at SYMBOLON_ICONS_LISTEN_ADDR and exits 0 when it
// answers 200 (the container image has no shell and no curl).
//
// Configuration (environment):
//
//	SYMBOLON_ICONS_LISTEN_ADDR       default 127.0.0.1:8090
//	SYMBOLON_ICONS_TRUSTED_PROXIES   CIDRs whose X-Forwarded-For is honoured for the rate limit, comma separated
//	SYMBOLON_ICONS_ALLOW_PRIVATE     "true" lets the service fetch from private addresses; refused unless the listen
//	                                 address is a loopback address (tests only, IC-31)
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"syscall"
	"time"

	"github.com/WayneNani/symbolon/server/internal/icons"
	"github.com/WayneNani/symbolon/server/internal/ratelimit"
	"github.com/WayneNani/symbolon/server/internal/telemetry"
)

const defaultListen = "127.0.0.1:8090"

// statsEvery is how often the aggregate counters are logged.
var statsEvery = time.Hour

func main() {
	os.Exit(realMain(context.Background(), os.Args[1:], os.Getenv, os.Stderr, func(string) {}))
}

// realMain runs the command and returns the exit code; ready receives the bound address once the service listens.
func realMain(ctx context.Context, args []string, getenv func(string) string, stderr io.Writer, ready func(string)) int {
	if slices.Equal(args, []string{"healthcheck"}) {
		return healthcheck(ctx, listenAddr(getenv), stderr)
	}
	logger := telemetry.NewLogger(stderr)
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, getenv, logger, ready); err != nil {
		logger.Error("icon service stopped", "err", err)
		return 1
	}
	return 0
}

func listenAddr(getenv func(string) string) string {
	if a := getenv("SYMBOLON_ICONS_LISTEN_ADDR"); a != "" {
		return a
	}
	return defaultListen
}

// errPrivate: SYMBOLON_ICONS_ALLOW_PRIVATE on a listener that is not loopback.
var errPrivate = errors.New("SYMBOLON_ICONS_ALLOW_PRIVATE needs a loopback listen address")

// allowFor returns the address rule of the fetcher: push.Public (nil), or for tests on loopback every address.
func allowFor(getenv func(string) string, listen string) (func(netip.Addr) bool, error) {
	if getenv("SYMBOLON_ICONS_ALLOW_PRIVATE") != "true" {
		return nil, nil
	}
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return nil, err
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return nil, errPrivate
	}
	if !a.IsLoopback() {
		return nil, errPrivate
	}
	return func(netip.Addr) bool { return true }, nil
}

func run(ctx context.Context, getenv func(string) string, logger *slog.Logger, ready func(string)) error {
	listen := listenAddr(getenv)
	trusted, err := ratelimit.ParsePrefixes(getenv("SYMBOLON_ICONS_TRUSTED_PROXIES"))
	if err != nil {
		return fmt.Errorf("SYMBOLON_ICONS_TRUSTED_PROXIES: %w", err)
	}
	allow, err := allowFor(getenv, listen)
	if err != nil {
		return err
	}
	svc := icons.New(icons.Config{Fetcher: icons.NewFetcher(icons.FetcherConfig{Allow: allow}), Trusted: trusted})
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           svc.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      40 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    8 << 10,
		ErrorLog:          log.New(quietWriter{logger}, "", 0),
	}
	logger.Info("icon service listening", "addr", ln.Addr().String(), "trusted_proxies", len(trusted),
		"allow_private", allow != nil)
	ready(ln.Addr().String())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	tick := time.NewTicker(statsEvery)
	defer tick.Stop()
	for {
		select {
		case err := <-done:
			return err
		case <-tick.C:
			logStats(logger, &svc.Stats)
		case <-ctx.Done():
			logStats(logger, &svc.Stats)
			sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			return srv.Shutdown(sctx)
		}
	}
}

// logStats logs the aggregate counters (IC-30).
func logStats(logger *slog.Logger, s *icons.Stats) {
	logger.Info("icon service counters", "requests", s.Requests.Load(), "refused", s.Refused.Load(),
		"rate_limited", s.Limited.Load(), "busy", s.Busy.Load(), "fetches", s.Fetches.Load(),
		"dropped", s.Dropped.Load(), "cache_hits", s.Hits.Load(), "icons", s.Icons.Load())
}

// quietWriter replaces the HTTP server's error lines, which can name the client address, by a fixed message.
type quietWriter struct{ logger *slog.Logger }

func (q quietWriter) Write(p []byte) (int, error) {
	q.logger.Warn("http server error (details withheld)")
	return len(p), nil
}

// healthcheck requests /healthz from the service at addr (an unspecified host is asked on 127.0.0.1): 0 for 200.
func healthcheck(ctx context.Context, addr string, stderr io.Writer) int {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "healthcheck:", err)
		return 1
	}
	ip := net.ParseIP(host)
	if ip == nil {
		ip = net.IPv4(127, 0, 0, 1) // a host name or an empty host
	}
	if ip.IsUnspecified() {
		ip = net.IPv4(127, 0, 0, 1)
	}
	host = ip.String()
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+net.JoinHostPort(host, port)+"/healthz", nil)
	res, err := (&http.Client{Transport: &http.Transport{Proxy: nil}}).Do(req)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "healthcheck:", err)
		return 1
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		_, _ = fmt.Fprintln(stderr, "healthcheck: status", res.StatusCode)
		return 1
	}
	return 0
}
