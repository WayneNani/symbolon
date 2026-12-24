package eso

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/machinehost"
)

// Defaults of the environment (docs/kubernetes.md).
const (
	DefaultListen = "0.0.0.0:8443"
	DefaultCert   = "/etc/symbolon-eso/tls/tls.crt"
	DefaultKey    = "/etc/symbolon-eso/tls/tls.key"
	DefaultConfig = "/etc/symbolon-eso/config/config.json"
	DefaultSeed   = "/etc/symbolon-eso/machine"
	DefaultState  = "/var/lib/symbolon-eso"
	DefaultFresh  = 15 * time.Second
)

// Env is the process environment of Main.
type Env struct {
	Getenv func(string) string
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	Now    func() time.Time
	Dial   machinehost.DialFunc
	// Started receives the bound addresses of the webhook and the health listener (tests); nil means none.
	Started func(api, health string)
	// Listen opens the listeners (tests); nil means net.Listen.
	Listen func(network, addr string) (net.Listener, error)
}

// Main runs symbolon-eso and returns the exit code: without arguments the service, "healthcheck live|ready" asks
// the running service's health listener (for exec probes, KE-15), "hash-token" prints the SHA-256 of the token on
// stdin as the configuration stores it (KE-6).
func Main(ctx context.Context, args []string, env Env) int {
	switch {
	case len(args) == 0:
		if err := Serve(ctx, env); err != nil {
			_, _ = fmt.Fprintln(env.Stderr, "symbolon-eso:", err)
			return 1
		}
		return 0
	case args[0] == "healthcheck":
		return healthcheck(ctx, args[1:], env)
	case args[0] == "hash-token":
		return hashToken(args[1:], env)
	}
	_, _ = fmt.Fprintln(env.Stderr, "usage: symbolon-eso [healthcheck live|ready | hash-token]")
	return 2
}

// setting returns an environment variable or its default.
func (e Env) setting(name, def string) string {
	if v := e.Getenv(name); v != "" {
		return v
	}
	return def
}

// settings is the parsed environment of the service.
type settings struct {
	listen, health, cert, key, config, seed, state, serverCA string
	fresh                                                    time.Duration
	plaintext                                                bool
}

func (e Env) settings() (*settings, error) {
	s := &settings{listen: e.setting("SYMBOLON_ESO_LISTEN", DefaultListen),
		health: e.setting("SYMBOLON_ESO_HEALTH_LISTEN", machinehost.DefaultHealth),
		cert:   e.setting("SYMBOLON_ESO_TLS_CERT", DefaultCert), key: e.setting("SYMBOLON_ESO_TLS_KEY", DefaultKey),
		config: e.setting("SYMBOLON_ESO_CONFIG", DefaultConfig), seed: e.setting("SYMBOLON_ESO_SEED", DefaultSeed),
		state: e.setting("SYMBOLON_ESO_STATE", DefaultState), serverCA: e.Getenv("SYMBOLON_ESO_SERVER_CA")}
	fresh, err := time.ParseDuration(e.setting("SYMBOLON_ESO_FRESH", DefaultFresh.String()))
	if err != nil {
		return nil, fmt.Errorf("%w: SYMBOLON_ESO_FRESH: %w", ErrSetup, err)
	}
	if fresh < 0 {
		return nil, fmt.Errorf("%w: SYMBOLON_ESO_FRESH is negative", ErrSetup)
	}
	if fresh > machinehost.MaxFresh {
		return nil, fmt.Errorf("%w: SYMBOLON_ESO_FRESH is above %s", ErrSetup, machinehost.MaxFresh)
	}
	s.fresh = fresh
	if !machinehost.Loopback(s.health) {
		return nil, fmt.Errorf("%w: SYMBOLON_ESO_HEALTH_LISTEN must be a loopback address (KE-15)", ErrSetup)
	}
	switch e.Getenv("SYMBOLON_ESO_PLAINTEXT") {
	case "":
	case "true":
		if !machinehost.Loopback(s.listen) {
			return nil, fmt.Errorf("%w: SYMBOLON_ESO_PLAINTEXT needs a loopback listen address (KE-6)", ErrSetup)
		}
		s.plaintext = true
	default:
		return nil, fmt.Errorf("%w: SYMBOLON_ESO_PLAINTEXT is \"true\" or unset", ErrSetup)
	}
	return s, nil
}

// Serve runs the service until ctx ends (KE-15, KE-16): configuration, seed and machine first (any failure stops
// it), then the webhook and the health listener; at the end readiness turns off and both shut down gracefully.
func Serve(ctx context.Context, env Env) error {
	s, err := env.settings()
	if err != nil {
		return err
	}
	logger := slog.New(slog.NewJSONHandler(env.Stderr, nil))
	raw, err := machinehost.ReadFile(s.config, MaxConfig)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrConfig, err)
	}
	cfg, err := ParseConfig(raw)
	if err != nil {
		return err
	}
	roots, err := machinehost.Roots(s.serverCA)
	if err != nil {
		return fmt.Errorf("%w: SYMBOLON_ESO_SERVER_CA: %w", ErrSetup, err)
	}
	var tlsConf *tls.Config
	if !s.plaintext {
		if tlsConf, err = machinehost.ServerTLS(s.cert, s.key); err != nil {
			return fmt.Errorf("%w: TLS: %w", ErrSetup, err)
		}
	}
	platform, store, reseeded, err := Seed(s.seed, s.state)
	if err != nil {
		return err
	}
	m, err := machine.Open(store, platform, machinehost.UnixClock(env.Now))
	if err != nil {
		return fmt.Errorf("%w: the machine does not open: %w", ErrSeed, err)
	}
	st := m.State()
	dial := func(ctx context.Context) (sync.Transport, error) {
		return env.Dial(ctx, st.Server, roots, st.Trust.Account.Account, m.Identity())
	}
	var ready atomic.Bool
	h := &Handler{Config: cfg, Source: machinehost.NewMachineSource(m, dial, s.fresh, env.Now), Logger: logger,
		Ready: ready.Load, Now: env.Now}
	host, err := machinehost.Start(machinehost.Config{API: s.listen, TLS: tlsConf, Handler: h,
		WriteTimeout: 40 * time.Second, MaxHeaderBytes: 8 << 10, Health: s.health, Probes: healthHandler(ready.Load),
		Logger: logger, Listen: env.Listen})
	if err != nil {
		return err
	}
	logStart(logger, s, cfg, st, reseeded, host.API, host.Health)
	ready.Store(true)
	if env.Started != nil {
		env.Started(host.API, host.Health)
	}
	err = host.Wait(ctx)
	ready.Store(false)
	logger.Info("symbolon-eso stopping")
	return errors.Join(err, host.Shutdown())
}

// logStart logs the configuration without secrets (KE-14).
func logStart(logger *slog.Logger, s *settings, cfg *Config, st machine.State, reseeded bool, api, health string) {
	clients := make([]string, 0, len(cfg.Clients))
	for _, c := range cfg.Clients {
		clients = append(clients, fmt.Sprintf("%s(%d rules)", c.Name, len(c.Rules)))
	}
	vaults := make([]string, 0, len(st.Grants))
	for _, g := range st.Grants {
		vaults = append(vaults, g.Name)
	}
	logger.Info("symbolon-eso listening", "addr", api, "tls", !s.plaintext, "health", health,
		"clients", strings.Join(clients, ","), "vaults", strings.Join(vaults, ","), "server", st.Server,
		"reseeded", reseeded, "fresh", s.fresh.String(), "cache_ttl_s", st.TTL)
}

// healthHandler serves /healthz and /readyz (KE-15).
func healthHandler(ready func() bool) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok\n") })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !ready() {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, "ok\n")
	})
	return mux
}

// healthcheck asks the health listener of a running service (KE-15).
func healthcheck(ctx context.Context, args []string, env Env) int {
	code := 2
	if len(args) == 1 {
		addr := env.setting("SYMBOLON_ESO_HEALTH_LISTEN", machinehost.DefaultHealth)
		code = machinehost.Healthcheck(ctx, addr, args[0], env.Stderr) //nolint:gosec // G602: one element
	}
	if code == 2 {
		_, _ = fmt.Fprintln(env.Stderr, "usage: symbolon-eso healthcheck live|ready")
	}
	return code
}

// hashToken reads one token line from stdin and prints its hash (KE-6).
func hashToken(args []string, env Env) int {
	if len(args) != 0 {
		_, _ = fmt.Fprintln(env.Stderr, "usage: symbolon-eso hash-token < token")
		return 2
	}
	line, err := bufio.NewReader(io.LimitReader(env.Stdin, MaxToken+2)).ReadString('\n')
	if errors.Is(err, io.EOF) {
		err = nil
	}
	if err != nil {
		_, _ = fmt.Fprintln(env.Stderr, "hash-token:", err)
		return 1
	}
	t := strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
	if err := CheckToken(t); err != nil {
		_, _ = fmt.Fprintf(env.Stderr, "hash-token: a token is %d…%d characters of A-Z a-z 0-9 + / = _ -\n",
			MinToken, MaxToken)
		return 1
	}
	_, _ = fmt.Fprintln(env.Stdout, TokenHash(t))
	return 0
}
