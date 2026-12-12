package broker

import (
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
	"path/filepath"
	gosync "sync"
	"sync/atomic"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
)

// Defaults of the local configuration (docs/broker.md).
const (
	DefaultConfig        = "/etc/symbolon-broker/broker.json"
	DefaultListen        = "0.0.0.0:8443"
	DefaultHealth        = "127.0.0.1:8081"
	DefaultPolicyRefresh = 60 * time.Second
	minPolicyRefresh     = 10 * time.Second
	maxPolicyRefresh     = time.Hour
	DefaultFresh         = 15 * time.Second
	ShutdownTimeout      = 10 * time.Second
	maxConfig            = 64 << 10
	maxCA                = 1 << 20
	auditTail            = 64 << 10
	filePlatform         = "platform-secret"
	dirMachine           = "machine"
)

// Config is the local configuration file of the broker host (docs/broker.md). Everything that decides what is
// issued lives in the policy (BR-5); this file only says where things are.
type Config struct {
	Listen        string `json:"listen"`
	HealthListen  string `json:"health_listen"`
	TLSCert       string `json:"tls_cert"`
	TLSKey        string `json:"tls_key"`
	Plaintext     bool   `json:"plaintext"`
	Home          string `json:"home"`
	ServerCA      string `json:"server_ca"`
	Policy        string `json:"policy"`
	PolicyRefresh string `json:"policy_refresh"`
	PolicyMaxAge  string `json:"policy_max_age"`
	Fresh         string `json:"fresh"`
	AuditLog      string `json:"audit_log"`
}

// settings is a validated Config.
type settings struct {
	Config
	policy  Ref
	refresh time.Duration
	maxAge  time.Duration
	fresh   time.Duration
}

// ParseConfig parses and validates the local configuration.
func ParseConfig(b []byte) (*settings, error) {
	var c Config
	if err := decodeStrict(b, &c); err != nil {
		return nil, fmt.Errorf("%w: not strict JSON with known members", ErrConfig)
	}
	s := &settings{Config: c}
	s.Listen = or(c.Listen, DefaultListen)
	s.HealthListen = or(c.HealthListen, DefaultHealth)
	if !loopbackAddr(s.HealthListen) {
		return nil, fmt.Errorf("%w: health_listen must be a loopback address", ErrConfig)
	}
	if c.Plaintext {
		if !loopbackAddr(s.Listen) {
			return nil, fmt.Errorf("%w: plaintext needs a loopback listen address", ErrConfig)
		}
	} else if c.TLSCert == "" {
		return nil, fmt.Errorf("%w: tls_cert and tls_key are required", ErrConfig)
	}
	if c.Home == "" {
		return nil, fmt.Errorf("%w: home is required", ErrConfig)
	}
	if c.AuditLog == "" {
		return nil, fmt.Errorf("%w: audit_log is required", ErrConfig)
	}
	var err error
	if s.policy, err = ParseRef(c.Policy); err != nil {
		return nil, fmt.Errorf("%w: policy is not a reference", ErrConfig)
	}
	if s.refresh, err = within(c.PolicyRefresh, DefaultPolicyRefresh, minPolicyRefresh, maxPolicyRefresh); err != nil {
		return nil, fmt.Errorf("%w: policy_refresh: %w", ErrConfig, err)
	}
	if s.maxAge, err = within(c.PolicyMaxAge, DefaultPolicyMaxAge, s.refresh,
		time.Duration(machine.MaxTTL)*time.Second); err != nil {
		return nil, fmt.Errorf("%w: policy_max_age: %w", ErrConfig, err)
	}
	if s.fresh, err = within(c.Fresh, DefaultFresh, 0, MaxFresh); err != nil {
		return nil, fmt.Errorf("%w: fresh: %w", ErrConfig, err)
	}
	return s, nil
}

func or(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// within parses a duration in [lo, hi]; empty means def.
func within(s string, def, lo, hi time.Duration) (time.Duration, error) {
	if s == "" {
		return def, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, errors.New("not a duration")
	}
	if d < lo {
		return 0, fmt.Errorf("below %s", lo)
	}
	if d > hi {
		return 0, fmt.Errorf("above %s", hi)
	}
	return d, nil
}

// loopbackAddr reports whether addr is host:port with a loopback IP address.
func loopbackAddr(addr string) bool {
	host, _, _ := net.SplitHostPort(addr) // no host on an error; a nil IP is not loopback
	return net.ParseIP(host).IsLoopback()
}

// DialFunc signs the machine in at server (05 §17 SV-9); roots is the server CA pool (nil: system roots). A failure
// to reach the server must match machine.ErrUnreachable.
type DialFunc func(ctx context.Context, server string, roots *x509.CertPool, account logs.ID,
	id *machine.Identity) (sync.Transport, error)

// Env is the process environment of Main.
type Env struct {
	Stdout io.Writer
	Stderr io.Writer
	Now    func() time.Time
	Dial   DialFunc
	// DB manages dynamic Postgres users; nil disables them.
	DB DynamicDB
	// Tick returns the channel of a periodic task; nil means a time.Ticker.
	Tick func(d time.Duration) <-chan time.Time
	// Started receives the bound addresses (tests); nil means none.
	Started func(api, health string)
	// Listen opens the listeners (tests); nil means net.Listen.
	Listen func(network, addr string) (net.Listener, error)
}

// Main runs symbolon-broker and returns the exit code:
//
//	symbolon-broker [-config FILE]          the service
//	symbolon-broker check-policy FILE       validate a policy before writing it to the vault
//	symbolon-broker audit-verify FILE       check the hash chain of an audit log
//	symbolon-broker healthcheck live|ready  ask the loopback health listener (127.0.0.1:8081 or -addr)
func Main(ctx context.Context, args []string, env Env) int {
	if len(args) == 0 {
		return serveMain(ctx, DefaultConfig, env)
	}
	switch args[0] {
	case "-config":
		if len(args) != 2 {
			return usage(env)
		}
		return serveMain(ctx, args[1], env)
	case "check-policy":
		return fileCommand(args, env, checkPolicy)
	case "audit-verify":
		return fileCommand(args, env, auditVerify)
	case "healthcheck":
		return healthcheck(ctx, args[1:], env)
	}
	return usage(env)
}

func usage(env Env) int {
	_, _ = fmt.Fprintln(env.Stderr, "usage: symbolon-broker [-config FILE] | check-policy FILE | audit-verify FILE |"+
		" healthcheck live|ready [-addr HOST:PORT]")
	return 2
}

func serveMain(ctx context.Context, config string, env Env) int {
	if err := Serve(ctx, config, env); err != nil {
		_, _ = fmt.Fprintln(env.Stderr, "symbolon-broker:", err)
		return 1
	}
	return 0
}

func fileCommand(args []string, env Env, run func([]byte, Env) error) int {
	if len(args) != 2 {
		return usage(env)
	}
	b, err := readFile(args[1], MaxPolicy+MaxPolicy)
	if err == nil {
		err = run(b, env)
	}
	if err != nil {
		_, _ = fmt.Fprintln(env.Stderr, "symbolon-broker:", err)
		return 1
	}
	return 0
}

func checkPolicy(b []byte, env Env) error {
	p, err := ParsePolicy(b)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(env.Stdout, "policy ok: %d issuers, %d roles, %d postgres targets, %d ssh CAs, %d agent roles\n",
		len(p.Issuers), len(p.Roles), len(p.Targets), len(p.CAs), len(p.AgentRoles))
	return nil
}

func auditVerify(b []byte, env Env) error {
	n, err := VerifyChain(b)
	if err != nil {
		return fmt.Errorf("%w after %d records", err, n)
	}
	_, _ = fmt.Fprintf(env.Stdout, "audit chain ok: %d records\n", n)
	return nil
}

// readFile reads a file of 1…limit bytes; the size is bounded before reading.
func readFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: a path of the operator
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", filepath.Base(path), limit)
	}
	if len(b) == 0 {
		return nil, fmt.Errorf("%s is empty", filepath.Base(path))
	}
	return b, nil
}

// Serve runs the service until ctx ends: configuration, machine and audit log first (any failure stops it), then
// the policy, the listeners and the periodic tasks; at the end readiness turns off and both listeners shut down.
func Serve(ctx context.Context, config string, env Env) error {
	raw, err := readFile(config, maxConfig)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrConfig, err)
	}
	s, err := ParseConfig(raw)
	if err != nil {
		return err
	}
	roots, err := serverRoots(s.ServerCA)
	if err != nil {
		return err
	}
	m, err := openMachine(s.Home, env.Now)
	if err != nil {
		return err
	}
	auditFile, last, err := openAudit(s.AuditLog)
	if err != nil {
		return err
	}
	defer func() { _ = auditFile.Close() }()
	logger := slog.New(slog.NewJSONHandler(env.Stderr, nil))
	st := m.State()
	dial := func(ctx context.Context) (sync.Transport, error) {
		return env.Dial(ctx, st.Server, roots, st.Trust.Account.Account, m.Identity())
	}
	src := NewMachineSource(m, dial, s.fresh, env.Now)
	b := &Broker{Source: src, Self: src, PolicyRef: s.policy, PolicyMaxAge: s.maxAge,
		Keys: &KeySets{Fetch: HTTPFetch, Now: env.Now, OnError: fetchLogger(logger)}, DB: env.DB, Now: env.Now, Start: env.Now(), Replay: &ReplayCache{}, Rates: &RoleRates{}}
	h := NewHandler(b, NewAudit(env.Now, last, auditFile, env.Stderr), logger, env.Now)
	return run(ctx, s, env, b, h, logger)
}

// run starts the listeners and the periodic tasks.
func run(ctx context.Context, s *settings, env Env, b *Broker, h *Handler, logger *slog.Logger) error {
	refreshPolicy(ctx, b, logger)
	listen := env.Listen
	if listen == nil {
		listen = net.Listen
	}
	api, err := listen("tcp", s.Listen)
	if err != nil {
		return err
	}
	if !s.Plaintext {
		cf := &certFiles{cert: s.TLSCert, key: s.TLSKey}
		if _, err := cf.get(nil); err != nil {
			_ = api.Close()
			return err
		}
		api = tls.NewListener(api, &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: cf.get})
	}
	hl, err := listen("tcp", s.HealthListen)
	if err != nil {
		_ = api.Close()
		return err
	}
	var stopping atomic.Bool
	ready := readiness(b, &stopping)
	quiet := log.New(quietWriter{logger}, "", 0)
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 60 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10, ErrorLog: quiet}
	hs := &http.Server{Handler: healthHandler(ready), ReadHeaderTimeout: 5 * time.Second, ErrorLog: quiet}
	logger.Info("symbolon-broker listening", "addr", api.Addr().String(), "tls", !s.Plaintext,
		"health", hl.Addr().String(), "policy", s.policy.String())
	done := make(chan error, 2)
	go func() { done <- srv.Serve(api) }()
	go func() { done <- hs.Serve(hl) }()
	tctx, stopTasks := context.WithCancel(ctx)
	var wg gosync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); every(tctx, env, s.refresh, func() { refreshPolicy(tctx, b, logger) }) }()
	go func() { defer wg.Done(); every(tctx, env, ReapInterval, func() { reap(tctx, b, logger) }) }()
	reap(ctx, b, logger)
	if env.Started != nil {
		env.Started(api.Addr().String(), hl.Addr().String())
	}
	select {
	case err = <-done:
	case <-ctx.Done():
	}
	stopping.Store(true)
	stopTasks()
	wg.Wait()
	sctx, cancel := context.WithTimeout(context.Background(), ShutdownTimeout)
	defer cancel()
	logger.Info("symbolon-broker stopping")
	return errors.Join(err, srv.Shutdown(sctx), hs.Shutdown(sctx))
}

// fetchLogger logs failed key set fetches.
func fetchLogger(logger *slog.Logger) func(string, error) {
	return func(iss string, err error) { logger.Warn("key set fetch failed", "issuer", iss, "error", err.Error()) }
}

// readiness is ready while the service is not stopping and holds a valid, fresh policy.
func readiness(b *Broker, stopping *atomic.Bool) func() bool {
	return func() bool {
		if stopping.Load() {
			return false
		}
		_, err := b.Policy()
		return err == nil
	}
}

// tick returns the channel of a periodic task: env.Tick, else a ticker for the life of the process.
func (env Env) tick(d time.Duration) <-chan time.Time {
	if env.Tick != nil {
		return env.Tick(d)
	}
	return time.NewTicker(d).C
}

// every runs f on every tick of d until ctx ends.
func every(ctx context.Context, env Env, d time.Duration, f func()) {
	c := env.tick(d)
	for {
		select {
		case <-ctx.Done():
			return
		case <-c:
			f()
		}
	}
}

func refreshPolicy(ctx context.Context, b *Broker, logger *slog.Logger) {
	if err := b.RefreshPolicy(ctx); err != nil {
		logger.Error("policy", "error", err.Error())
	}
}

// reap runs the Postgres reaper (BR-26) and the reaper of the Forgejo agent tokens (BR-43) and logs what they
// deleted and their errors.
func reap(ctx context.Context, b *Broker, logger *slog.Logger) {
	dropped, err := b.Reap(ctx)
	for target, names := range dropped {
		for _, n := range names {
			logger.Info("postgres user dropped", "target", target, "role", n)
		}
	}
	if err != nil {
		logger.Error("postgres reaper", "error", err.Error())
	}
	deleted, err := b.ReapTokens(ctx)
	for role, n := range deleted {
		if n > 0 {
			logger.Info("agent tokens deleted", "role", role, "count", n)
		}
	}
	if err != nil {
		logger.Error("agent token reaper", "error", err.Error())
	}
}

// openMachine opens the machine of the CLI data directory home (BR-1): platform-secret and machine/.
func openMachine(home string, now func() time.Time) (*machine.Machine, error) {
	ps, err := readFile(filepath.Join(home, filePlatform), crypto.KeySize)
	if err != nil {
		return nil, fmt.Errorf("%w: platform secret: %w", ErrConfig, err)
	}
	if len(ps) != crypto.KeySize {
		return nil, fmt.Errorf("%w: platform-secret is not %d bytes", ErrConfig, crypto.KeySize)
	}
	unix := func() uint64 { return uint64(now().Unix()) } //nolint:gosec // G115: clock seconds
	m, err := machine.Open(sync.FileStore{Dir: filepath.Join(home, dirMachine)}, crypto.Secret(ps), unix)
	if err != nil {
		return nil, fmt.Errorf("%w: the machine does not open: %w", ErrConfig, err)
	}
	return m, nil
}

// openAudit opens the audit log for appending (mode 0600) and returns its last line.
func openAudit(path string) (*os.File, []byte, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_APPEND|os.O_CREATE, 0o600) //nolint:gosec // G304: the operator's path
	if err != nil {
		return nil, nil, fmt.Errorf("%w: audit log: %w", ErrConfig, err)
	}
	fi, _ := f.Stat() // an open file always has a stat
	tail := make([]byte, auditTail)
	n, _ := f.ReadAt(tail, max(fi.Size()-auditTail, 0)) // a short read starts the chain from a wrong line, which audit-verify shows there
	return f, LastLine(tail[:n]), nil
}

// serverRoots loads the CA pool of the Symbolon server (nil without a file: the system roots).
func serverRoots(path string) (*x509.CertPool, error) {
	if path == "" {
		return nil, nil
	}
	b, err := readFile(path, maxCA)
	if err != nil {
		return nil, fmt.Errorf("%w: server_ca: %w", ErrConfig, err)
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("%w: server_ca holds no PEM certificate", ErrConfig)
	}
	return p, nil
}

// HTTPFetch fetches the key set of an issuer (BR-20): HTTPS only, TLS 1.2 or later with the issuer's CA bundle or
// the system roots, no proxy, no redirects, no cookies, status 200, at most MaxKeySet bytes.
func HTTPFetch(ctx context.Context, iss *Issuer) ([]byte, error) {
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if len(iss.CAPEM) != 0 {
		tc.RootCAs = x509.NewCertPool()
		if !tc.RootCAs.AppendCertsFromPEM(iss.CAPEM) {
			return nil, errors.New("the issuer's ca holds no PEM certificate")
		}
	}
	cl := &http.Client{Transport: &http.Transport{Proxy: nil, TLSClientConfig: tc, ForceAttemptHTTP2: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	// The URL comes from the policy, which only the vault's writers can change (BR-10), never from a token.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, iss.JWKSURL, nil) //nolint:gosec // G704: see above
	if err != nil {
		return nil, err
	}
	res, err := cl.Do(req) //nolint:gosec // G704: the policy's jwks_url (BR-10)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", res.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, MaxKeySet+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxKeySet {
		return nil, errors.New("key set too large")
	}
	return b, nil
}

// certFiles serves the TLS certificate from files and loads them again when either changed (BR-32).
type certFiles struct {
	cert, key string
	mu        gosync.Mutex
	stamp     [2]fileStamp
	c         *tls.Certificate
}

type fileStamp struct{ size, mod int64 }

func (f *certFiles) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	stamp, err := stamps(f.cert, f.key)
	if err != nil {
		return nil, fmt.Errorf("%w: TLS: %w", ErrConfig, err)
	}
	if stamp == f.stamp {
		return f.c, nil
	}
	c, err := tls.LoadX509KeyPair(f.cert, f.key)
	if err != nil {
		return nil, fmt.Errorf("%w: TLS: %w", ErrConfig, err)
	}
	f.stamp, f.c = stamp, &c
	return f.c, nil
}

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

// quietWriter replaces the HTTP server's error lines, which can name client addresses, by a fixed message.
type quietWriter struct{ logger *slog.Logger }

func (q quietWriter) Write(p []byte) (int, error) {
	q.logger.Warn("http server error (details withheld)")
	return len(p), nil
}

// healthcheck asks the health listener: "live" for /healthz, "ready" for /readyz; 0 for 200.
func healthcheck(ctx context.Context, args []string, env Env) int {
	addr := DefaultHealth
	switch len(args) {
	case 1:
	case 3:
		flag, value := args[1], args[2] //nolint:gosec // G602: three elements
		if flag != "-addr" {
			return usage(env)
		}
		addr = value
	default:
		return usage(env)
	}
	path, ok := map[string]string{"live": "/healthz", "ready": "/readyz"}[args[0]]
	if !ok {
		return usage(env)
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+path, nil)
	var res *http.Response
	if err == nil {
		res, err = (&http.Client{Transport: &http.Transport{Proxy: nil}}).Do(req)
	}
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
