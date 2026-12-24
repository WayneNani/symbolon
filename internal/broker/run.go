package broker

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	gosync "sync"
	"sync/atomic"
	"time"

	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/machinehost"
)

// Defaults of the local configuration (docs/broker.md).
const (
	DefaultConfig        = "/etc/symbolon-broker/broker.json"
	DefaultListen        = "0.0.0.0:8443"
	DefaultPolicyRefresh = 60 * time.Second
	minPolicyRefresh     = 10 * time.Second
	maxPolicyRefresh     = time.Hour
	DefaultFresh         = 15 * time.Second
	maxConfig            = 64 << 10
	auditTail            = 64 << 10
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
	policy  machine.Ref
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
	s.HealthListen = or(c.HealthListen, machinehost.DefaultHealth)
	if !machinehost.Loopback(s.HealthListen) {
		return nil, fmt.Errorf("%w: health_listen must be a loopback address", ErrConfig)
	}
	if c.Plaintext {
		if !machinehost.Loopback(s.Listen) {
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
	if s.policy, err = machine.ParseRef(c.Policy); err != nil {
		return nil, fmt.Errorf("%w: policy is not a reference", ErrConfig)
	}
	if s.refresh, err = within(c.PolicyRefresh, DefaultPolicyRefresh, minPolicyRefresh, maxPolicyRefresh); err != nil {
		return nil, fmt.Errorf("%w: policy_refresh: %w", ErrConfig, err)
	}
	if s.maxAge, err = within(c.PolicyMaxAge, DefaultPolicyMaxAge, s.refresh,
		time.Duration(machine.MaxTTL)*time.Second); err != nil {
		return nil, fmt.Errorf("%w: policy_max_age: %w", ErrConfig, err)
	}
	if s.fresh, err = within(c.Fresh, DefaultFresh, 0, machinehost.MaxFresh); err != nil {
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

// Env is the process environment of Main.
type Env struct {
	Stdout io.Writer
	Stderr io.Writer
	Now    func() time.Time
	Dial   machinehost.DialFunc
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
	b, err := machinehost.ReadFile(args[1], MaxPolicy+MaxPolicy)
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

// Serve runs the service until ctx ends: configuration, machine and audit log first (any failure stops it), then
// the policy, the listeners and the periodic tasks; at the end readiness turns off and both listeners shut down.
func Serve(ctx context.Context, config string, env Env) error {
	raw, err := machinehost.ReadFile(config, maxConfig)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrConfig, err)
	}
	s, err := ParseConfig(raw)
	if err != nil {
		return err
	}
	roots, err := machinehost.Roots(s.ServerCA)
	if err != nil {
		return fmt.Errorf("%w: server_ca: %w", ErrConfig, err)
	}
	m, err := machinehost.OpenMachine(s.Home, env.Now)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrConfig, err)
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
	src := machinehost.NewMachineSource(m, dial, s.fresh, env.Now)
	b := &Broker{Source: src, Self: src, PolicyRef: s.policy, PolicyMaxAge: s.maxAge,
		Keys: &KeySets{Fetch: HTTPFetch, Now: env.Now, OnError: fetchLogger(logger)}, DB: env.DB, Now: env.Now, Start: env.Now(), Replay: &ReplayCache{}, Rates: &RoleRates{}}
	h := NewHandler(b, NewAudit(env.Now, last, auditFile, env.Stderr), logger, env.Now)
	return run(ctx, s, env, b, h, logger)
}

// run starts the listeners and the periodic tasks.
func run(ctx context.Context, s *settings, env Env, b *Broker, h *Handler, logger *slog.Logger) error {
	var tlsConf *tls.Config
	if !s.Plaintext {
		var err error
		if tlsConf, err = machinehost.ServerTLS(s.TLSCert, s.TLSKey); err != nil {
			return fmt.Errorf("%w: TLS: %w", ErrConfig, err)
		}
	}
	refreshPolicy(ctx, b, logger)
	var stopping atomic.Bool
	host, err := machinehost.Start(machinehost.Config{API: s.Listen, TLS: tlsConf, Handler: h,
		WriteTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10, Health: s.HealthListen,
		Probes: healthHandler(readiness(b, &stopping)), Logger: logger, Listen: env.Listen})
	if err != nil {
		return err
	}
	logger.Info("symbolon-broker listening", "addr", host.API, "tls", !s.Plaintext, "health", host.Health,
		"policy", s.policy.String())
	tctx, stopTasks := context.WithCancel(ctx)
	var wg gosync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); every(tctx, env, s.refresh, func() { refreshPolicy(tctx, b, logger) }) }()
	go func() { defer wg.Done(); every(tctx, env, ReapInterval, func() { reap(tctx, b, logger) }) }()
	reap(ctx, b, logger)
	if env.Started != nil {
		env.Started(host.API, host.Health)
	}
	err = host.Wait(ctx)
	stopping.Store(true)
	stopTasks()
	wg.Wait()
	logger.Info("symbolon-broker stopping")
	return errors.Join(err, host.Shutdown())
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

// reap runs the Postgres reaper (BR-26) and the reaper of the agent tokens (BR-43) and logs what they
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

// healthcheck asks the health listener, at 127.0.0.1:8081 or -addr.
func healthcheck(ctx context.Context, args []string, env Env) int {
	addr, code := machinehost.DefaultHealth, 2
	if len(args) == 3 && args[1] == "-addr" { //nolint:gosec // G602: three elements
		addr, args = args[2], args[:1] //nolint:gosec // G602: three elements
	}
	if len(args) == 1 {
		code = machinehost.Healthcheck(ctx, addr, args[0], env.Stderr)
	}
	if code == 2 {
		return usage(env)
	}
	return code
}
