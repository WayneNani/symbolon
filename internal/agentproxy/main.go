package agentproxy

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/agent"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/agentclient"
)

// Env is what Main needs from the process; tests inject everything.
type Env struct {
	Getenv func(string) string
	Stdout io.Writer
	Stderr io.Writer
	Now    func() time.Time
	// Dial signs the agent identity in at the server (a machine session with the agent calls).
	Dial func(ctx context.Context, server string, roots *x509.CertPool, account logs.ID,
		id *machine.Identity) (agentclient.Transport, error)
	// Listen opens the proxy's listener (nil: Listen, loopback only).
	Listen func(addr string) (net.Listener, error)
	// Upstream replaces the upstream transport (nil: DefaultUpstream; tests point it at a fake API).
	Upstream http.RoundTripper
	// Started is called with the listen address once the proxy serves (tests).
	Started func(addr string)
	// Poll is the interval between two polls for a decision (0: agentclient.DefaultPoll).
	Poll time.Duration
}

const usage = `symbolon-proxy --home DIR --token-file FILE --secret HANDLE@HOST[,HOST…][/HEADER[,HEADER…]]…
               [--listen 127.0.0.1:8411] [--window 5m] [--timeout 2m] [--purpose TEXT] [--server-ca FILE]

The agent identity is a machine created by 'SYMBOLON_HOME=DIR symbolon machine init' and registered with
'symbolon agent register' on a device of the owner (docs/agents.md). The proxy writes the http_proxy setting for the
agent's sandbox, which holds the proxy token, to FILE (mode 0600, replaced at every start, removed at exit) and
prints the placeholders; it never prints or logs the token or a value.`

// multi is a repeatable string flag.
type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

// ParseSecret parses one --secret: HANDLE@HOST[,HOST…][/HEADER[,HEADER…]] (PX-1); hosts are lowercased.
func ParseSecret(s string) (Secret, error) {
	handle, rest, ok := strings.Cut(s, "@")
	if !ok {
		return Secret{}, ErrConfig
	}
	hosts, headers, custom := strings.Cut(rest, "/")
	sec := Secret{Handle: handle, Headers: []string{"Authorization"}}
	for h := range strings.SplitSeq(hosts, ",") {
		sec.Hosts = append(sec.Hosts, strings.ToLower(h))
	}
	if custom {
		sec.Headers = nil
		for h := range strings.SplitSeq(headers, ",") {
			sec.Headers = append(sec.Headers, textproto.CanonicalMIMEHeaderKey(h))
		}
	}
	return sec, checkSecret(sec)
}

// Main runs symbolon-proxy and returns the exit code.
func Main(ctx context.Context, args []string, env Env) int {
	err := run(ctx, args, env)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		fmt.Fprintln(env.Stderr, "symbolon-proxy:", err)
		return 1
	}
	return 0
}

func run(ctx context.Context, args []string, env Env) error {
	fs := flag.NewFlagSet("symbolon-proxy", flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	fs.Usage = func() { fmt.Fprintln(env.Stderr, usage) }
	var secrets multi
	fs.Var(&secrets, "secret", "a secret the proxy may ask for (repeatable)")
	home := fs.String("home", env.Getenv("SYMBOLON_HOME"), "data directory with the agent identity")
	listen := fs.String("listen", "127.0.0.1:8411", "loopback address of the proxy")
	window := fs.Duration("window", DefaultWindow, "window to ask for per approval (1s…1h)")
	timeout := fs.Duration("timeout", DefaultTimeout, "wait for a decision (at most 9m)")
	purpose := fs.String("purpose", "", "purpose shown to the human when a request has no X-Symbolon-Purpose")
	serverCA := fs.String("server-ca", "", "PEM file with the roots of the Symbolon server (default: system roots)")
	tokenFile := fs.String("token-file", "", "file that receives the http_proxy line with the proxy token (mode 0600)")
	brokerURL := fs.String("broker", env.Getenv("SYMBOLON_BROKER"), "URL of the symbolon-broker that mints tokens for secrets with a broker")
	brokerCA := fs.String("broker-ca", "", "PEM file with the roots of the broker (default: system roots)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *home == "" {
		return fmt.Errorf("%w: --home or SYMBOLON_HOME is required", ErrConfig)
	}
	if *tokenFile == "" {
		return fmt.Errorf("%w: --token-file is required (the token never goes to stdout or a log, PX-2)", ErrConfig)
	}
	cfg := Config{Window: *window, Timeout: *timeout, Purpose: *purpose, Token: newToken()}
	for _, s := range secrets {
		sec, err := ParseSecret(s)
		if err != nil {
			return fmt.Errorf("%w: --secret %q", ErrConfig, s)
		}
		cfg.Secrets = append(cfg.Secrets, sec)
	}
	roots, err := loadRoots(*serverCA)
	if err != nil {
		return err
	}
	now := func() uint64 { return uint64(max(env.Now().Unix(), 0)) }
	m, err := openMachine(*home, now)
	if err != nil {
		return err
	}
	st := m.State()
	t, err := env.Dial(ctx, st.Server, roots, st.Trust.Account.Account, m.Identity())
	if err != nil {
		return err
	}
	asker := agentclient.New(m, env.Now, nil, env.Poll)
	if *brokerURL != "" {
		broots, err := loadRoots(*brokerCA)
		if err != nil {
			return err
		}
		bc, err := agentclient.NewBrokerClient(*brokerURL, broots)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrConfig, err)
		}
		asker.WithBroker(bc)
	}
	cfg.Ask = func(ctx context.Context, p agent.Params, timeout time.Duration) (*agent.Decision, error) {
		_, d, err := asker.Ask(ctx, t, p, timeout)
		return d, err
	}
	logger := slog.New(slog.NewJSONHandler(env.Stderr, nil))
	cfg.Logger = logger
	cfg.Upstream = env.Upstream
	p, err := New(cfg)
	if err != nil {
		return err
	}
	lis := env.Listen
	if lis == nil {
		lis = Listen
	}
	l, err := lis(*listen)
	if err != nil {
		return err
	}
	if err := writeTokenFile(*tokenFile, "http_proxy=http://agent:"+cfg.Token+"@"+l.Addr().String()+"\n"); err != nil {
		_ = l.Close()
		return err
	}
	defer func() { _ = os.Remove(*tokenFile) }()
	fmt.Fprintf(env.Stdout, "http_proxy (with the proxy token) written to %s\n", *tokenFile)
	for _, s := range cfg.Secrets {
		fmt.Fprintf(env.Stdout, "placeholder %s=%s (hosts %s, headers %s)\n", s.Handle, Placeholder(s.Handle),
			strings.Join(s.Hosts, ","), strings.Join(s.Headers, ","))
	}
	logger.Info("symbolon-proxy started", "agent", m.Identity().ID().String()[:8], "secrets", len(cfg.Secrets))
	if env.Started != nil {
		env.Started(l.Addr().String())
	}
	return Serve(ctx, l, p, logger)
}

// writeTokenFile replaces file with content, mode 0600 from its creation: a new file in the same directory, renamed
// over the old one (a symlink at file is replaced, never followed). Only the proxy's user reads it (PX-2).
func writeTokenFile(file, content string) error {
	tmp, err := os.CreateTemp(filepath.Dir(file), ".symbolon-proxy-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // gone after the rename; left over only after a failure
	_, werr := tmp.WriteString(content)
	if err := errors.Join(werr, tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), file)
}

// newToken returns a random 128-bit proxy token in hex (PX-2).
func newToken() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b) // crypto/rand never fails (Go >= 1.24)
	return hex.EncodeToString(b)
}

// loadRoots reads a PEM file of root certificates; "" means the system roots (nil).
func loadRoots(file string) (*x509.CertPool, error) {
	if file == "" {
		return nil, nil
	}
	b, err := os.ReadFile(file) //nolint:gosec // G304: the operator's file
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("%w: no certificate in the CA file", ErrConfig)
	}
	return pool, nil
}

// openMachine opens the agent identity of a CLI data directory: platform-secret and machine/ (docs/cli.md).
func openMachine(home string, now func() uint64) (*machine.Machine, error) {
	platform, err := os.ReadFile(filepath.Join(home, "platform-secret")) //nolint:gosec // G304: a file of the CLI data directory
	if err != nil {
		return nil, fmt.Errorf("%w: no agent identity in %s (symbolon machine init)", ErrConfig, home)
	}
	return machine.Open(sync.FileStore{Dir: filepath.Join(home, "machine")}, platform, now)
}
