package eso

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	gosync "sync"
	"sync/atomic"
	"time"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
)

// Defaults of the environment (docs/kubernetes.md).
const (
	DefaultListen = "0.0.0.0:8443"
	DefaultHealth = "127.0.0.1:8081"
	DefaultCert   = "/etc/symbolon-eso/tls/tls.crt"
	DefaultKey    = "/etc/symbolon-eso/tls/tls.key"
	DefaultConfig = "/etc/symbolon-eso/config/config.json"
	DefaultSeed   = "/etc/symbolon-eso/machine"
	DefaultState  = "/var/lib/symbolon-eso"
	DefaultFresh  = 15 * time.Second
)

// ShutdownTimeout bounds the graceful shutdown (KE-16).
const ShutdownTimeout = 10 * time.Second

// maxCA bounds the server CA file.
const maxCA = 1 << 20

// DialFunc signs the machine in at server (05 §17 SV-9). roots is the CA pool of SYMBOLON_ESO_SERVER_CA (nil: the
// system roots). A failure to reach the server must match machine.ErrUnreachable.
type DialFunc func(ctx context.Context, server string, roots *x509.CertPool, account logs.ID,
	id *machine.Identity) (sync.Transport, error)

// Env is the process environment of Main.
type Env struct {
	Getenv func(string) string
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	Now    func() time.Time
	Dial   DialFunc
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
		health: e.setting("SYMBOLON_ESO_HEALTH_LISTEN", DefaultHealth),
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
	if fresh > MaxFresh {
		return nil, fmt.Errorf("%w: SYMBOLON_ESO_FRESH is above %s", ErrSetup, MaxFresh)
	}
	s.fresh = fresh
	if !loopback(s.health) {
		return nil, fmt.Errorf("%w: SYMBOLON_ESO_HEALTH_LISTEN must be a loopback address (KE-15)", ErrSetup)
	}
	switch e.Getenv("SYMBOLON_ESO_PLAINTEXT") {
	case "":
	case "true":
		if !loopback(s.listen) {
			return nil, fmt.Errorf("%w: SYMBOLON_ESO_PLAINTEXT needs a loopback listen address (KE-6)", ErrSetup)
		}
		s.plaintext = true
	default:
		return nil, fmt.Errorf("%w: SYMBOLON_ESO_PLAINTEXT is \"true\" or unset", ErrSetup)
	}
	return s, nil
}

// loopback reports whether addr is host:port with a loopback IP address.
func loopback(addr string) bool {
	host, _, _ := net.SplitHostPort(addr) // no host on an error; a nil IP is not loopback
	return net.ParseIP(host).IsLoopback()
}

// Serve runs the service until ctx ends (KE-15, KE-16): configuration, seed and machine first (any failure stops
// it), then the webhook and the health listener; at the end readiness turns off and both shut down gracefully.
func Serve(ctx context.Context, env Env) error {
	s, err := env.settings()
	if err != nil {
		return err
	}
	logger := slog.New(slog.NewJSONHandler(env.Stderr, nil))
	raw, err := readMounted(s.config, MaxConfig)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrConfig, err)
	}
	cfg, err := ParseConfig(raw)
	if err != nil {
		return err
	}
	roots, err := serverRoots(s.serverCA)
	if err != nil {
		return err
	}
	var tlsConf *tls.Config
	if !s.plaintext {
		cf := &certFiles{cert: s.cert, key: s.key}
		if _, err := cf.get(nil); err != nil {
			return err
		}
		tlsConf = &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: cf.get}
	}
	platform, store, reseeded, err := Seed(s.seed, s.state)
	if err != nil {
		return err
	}
	unix := func() uint64 { return uint64(env.Now().Unix()) } //nolint:gosec // G115: clock seconds
	m, err := machine.Open(store, platform, unix)
	if err != nil {
		return fmt.Errorf("%w: the machine does not open: %w", ErrSeed, err)
	}
	st := m.State()
	dial := func(ctx context.Context) (sync.Transport, error) {
		return env.Dial(ctx, st.Server, roots, st.Trust.Account.Account, m.Identity())
	}
	var ready atomic.Bool
	h := &Handler{Config: cfg, Source: NewMachineSource(m, dial, s.fresh, env.Now), Logger: logger,
		Ready: ready.Load, Now: env.Now}
	listen := env.Listen
	if listen == nil {
		listen = net.Listen
	}
	api, err := listen("tcp", s.listen)
	if err != nil {
		return err
	}
	if tlsConf != nil {
		api = tls.NewListener(api, tlsConf)
	}
	hl, err := listen("tcp", s.health)
	if err != nil {
		_ = api.Close()
		return err
	}
	quiet := log.New(quietWriter{logger}, "", 0)
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 40 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 8 << 10, ErrorLog: quiet}
	hs := &http.Server{Handler: healthHandler(ready.Load), ReadHeaderTimeout: 5 * time.Second, ErrorLog: quiet}
	logStart(logger, s, cfg, st, reseeded, api.Addr().String(), hl.Addr().String())
	done := make(chan error, 2)
	go func() { done <- srv.Serve(api) }()
	go func() { done <- hs.Serve(hl) }()
	ready.Store(true)
	if env.Started != nil {
		env.Started(api.Addr().String(), hl.Addr().String())
	}
	select {
	case err = <-done:
	case <-ctx.Done():
	}
	ready.Store(false)
	sctx, cancel := context.WithTimeout(context.Background(), ShutdownTimeout)
	defer cancel()
	logger.Info("symbolon-eso stopping")
	return errors.Join(err, srv.Shutdown(sctx), hs.Shutdown(sctx))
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

// serverRoots loads the CA pool of the Symbolon server (nil without a file: the system roots).
func serverRoots(path string) (*x509.CertPool, error) {
	if path == "" {
		return nil, nil
	}
	b, err := readMounted(path, maxCA)
	if err != nil {
		return nil, fmt.Errorf("%w: SYMBOLON_ESO_SERVER_CA: %w", ErrSetup, err)
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("%w: SYMBOLON_ESO_SERVER_CA holds no PEM certificate", ErrSetup)
	}
	return p, nil
}

// certFiles serves the TLS certificate from files and loads them again when either changed (cert-manager or a
// re-created Secret, KE-6).
type certFiles struct {
	cert, key string
	mu        gosync.Mutex
	stamp     [2]fileStamp
	c         *tls.Certificate
}

// fileStamp identifies the contents of a file by size and modification time.
type fileStamp struct{ size, mod int64 }

func (f *certFiles) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	stamp, err := stamps(f.cert, f.key)
	if err != nil {
		return nil, fmt.Errorf("%w: TLS: %w", ErrSetup, err)
	}
	if stamp == f.stamp {
		return f.c, nil
	}
	c, err := tls.LoadX509KeyPair(f.cert, f.key)
	if err != nil {
		return nil, fmt.Errorf("%w: TLS: %w", ErrSetup, err)
	}
	f.stamp, f.c = stamp, &c
	return f.c, nil
}

// stamps identifies the current contents of the two files.
func stamps(cert, key string) ([2]fileStamp, error) {
	var out [2]fileStamp
	for i, p := range []string{cert, key} {
		fi, err := os.Stat(p)
		if err != nil {
			return out, err
		}
		out[i] = fileStamp{size: fi.Size(), mod: fi.ModTime().UnixNano()}
	}
	return out, nil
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

// quietWriter replaces the HTTP server's error lines, which can name client addresses, by a fixed message (KE-14).
type quietWriter struct{ logger *slog.Logger }

func (q quietWriter) Write(p []byte) (int, error) {
	q.logger.Warn("http server error (details withheld)")
	return len(p), nil
}

// healthPaths are the probes of the healthcheck command.
var healthPaths = map[string]string{"live": "/healthz", "ready": "/readyz"}

func healthUsage(env Env) int {
	_, _ = fmt.Fprintln(env.Stderr, "usage: symbolon-eso healthcheck live|ready")
	return 2
}

// healthcheck asks the health listener of a running service (KE-15): "live" for /healthz, "ready" for /readyz;
// 0 for 200.
func healthcheck(ctx context.Context, args []string, env Env) int {
	if len(args) != 1 {
		return healthUsage(env)
	}
	path, ok := healthPaths[args[0]]
	if !ok {
		return healthUsage(env)
	}
	addr := env.setting("SYMBOLON_ESO_HEALTH_LISTEN", DefaultHealth)
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+path, nil)
	if err != nil {
		_, _ = fmt.Fprintln(env.Stderr, "healthcheck:", err)
		return 1
	}
	res, err := (&http.Client{Transport: &http.Transport{Proxy: nil}}).Do(req)
	if err != nil {
		_, _ = fmt.Fprintln(env.Stderr, "healthcheck:", err)
		return 1
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		_, _ = fmt.Fprintln(env.Stderr, "healthcheck: status", res.StatusCode)
		return 1
	}
	return 0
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
