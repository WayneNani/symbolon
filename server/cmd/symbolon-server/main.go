// Command symbolon-server serves the Symbolon Connect API. It serves no HTML: the only routes are the Connect
// services (internal/api) and /healthz. TLS is terminated by the reverse proxy in front of it.
//
// Configuration (environment):
//
//	SYMBOLON_DATABASE_URL       runtime role app_rw, sslmode=verify-full (required)
//	SYMBOLON_ORIGIN             public origin of this server, e.g. https://vault.example.org (required)
//	SYMBOLON_LISTEN_ADDR        default 127.0.0.1:8080
//	SYMBOLON_WEBAUTHN_ORIGINS   web origins for RP ID symbolon.tools, default https://symbolon.tools
//	SYMBOLON_WEBAUTHN_OPAQUE_ORIGINS  native-app origins (android:apk-key-hash:...), comma separated
//	SYMBOLON_TRUSTED_PROXIES    CIDRs whose X-Forwarded-For is honoured, comma separated
//	SYMBOLON_INSECURE_DB        "true" allows a database URL without verify-full (local development only)
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/WayneNani/symbolon/server/internal/api"
	"github.com/WayneNani/symbolon/server/internal/auth"
	"github.com/WayneNani/symbolon/server/internal/ratelimit"
	"github.com/WayneNani/symbolon/server/internal/store"
	"github.com/WayneNani/symbolon/server/internal/telemetry"
)

func main() {
	log := telemetry.NewLogger(os.Stderr)
	slog.SetDefault(log)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Getenv, log, nil)
	stop()
	if err != nil {
		log.Error("server stopped", "err", err)
		os.Exit(1)
	}
}

type config struct {
	dbURL      string
	origin     string
	listen     string
	origins    []string
	opaque     []string
	proxies    string
	insecureDB bool
}

func loadConfig(getenv func(string) string) (config, error) {
	c := config{
		dbURL:      getenv("SYMBOLON_DATABASE_URL"),
		origin:     getenv("SYMBOLON_ORIGIN"),
		listen:     getenv("SYMBOLON_LISTEN_ADDR"),
		origins:    list(getenv("SYMBOLON_WEBAUTHN_ORIGINS")),
		opaque:     list(getenv("SYMBOLON_WEBAUTHN_OPAQUE_ORIGINS")),
		proxies:    getenv("SYMBOLON_TRUSTED_PROXIES"),
		insecureDB: getenv("SYMBOLON_INSECURE_DB") == "true",
	}
	if c.dbURL == "" {
		return c, errors.New("SYMBOLON_DATABASE_URL is required")
	}
	u, err := url.Parse(c.origin)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" || u.RawQuery != "" {
		return c, errors.New("SYMBOLON_ORIGIN must be an https origin without path, e.g. https://vault.example.org")
	}
	if c.listen == "" {
		c.listen = "127.0.0.1:8080"
	}
	if len(c.origins) == 0 {
		c.origins = []string{auth.DefaultOrigin}
	}
	return c, nil
}

func list(s string) []string {
	var out []string
	for f := range strings.SplitSeq(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// run serves until ctx ends. ready, when set, receives the bound address (tests listen on port 0).
func run(ctx context.Context, getenv func(string) string, log *slog.Logger, ready func(string)) error {
	cfg, err := loadConfig(getenv)
	if err != nil {
		return err
	}
	proxies, err := ratelimit.ParsePrefixes(cfg.proxies)
	if err != nil {
		return fmt.Errorf("SYMBOLON_TRUSTED_PROXIES: %w", err)
	}
	wa, err := auth.NewWebAuthn(cfg.origins, cfg.opaque)
	if err != nil {
		return fmt.Errorf("webauthn: %w", err)
	}
	st, err := store.Open(ctx, cfg.dbURL, !cfg.insecureDB)
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	defer st.Close()

	handler := routes(st, wa, cfg.origin, proxies, log)
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	ln, err := net.Listen("tcp", cfg.listen)
	if err != nil {
		return err
	}
	if ready != nil {
		ready(ln.Addr().String())
	}
	log.InfoContext(ctx, "listening", "addr", ln.Addr().String())
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return srv.Shutdown(shutdown)
}

// routes is the only place that mounts handlers: the Connect API and the health check, nothing else.
func routes(st *store.Store, wa *auth.WebAuthn, origin string, proxies []netip.Prefix, log *slog.Logger) http.Handler {
	apiHandler := api.NewHandler(api.Config{
		Store: st, WebAuthn: wa, Origin: origin,
		Public: ratelimit.New(1, 30), // per client address: 30 at once, then 1 per second
	})
	authed := auth.Middleware(st.SessionByToken, auth.NewReplay(1<<20), time.Now, apiHandler)
	all := ratelimit.New(20, 200) // every request, per client address
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if err := st.Ping(r.Context()); err != nil {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.Handle("POST /", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !all.Allow(ratelimit.ClientIPFrom(r.Context())) {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return
		}
		authed.ServeHTTP(w, r)
	}))
	return telemetry.Middleware(log, ratelimit.Middleware(proxies, mux))
}
