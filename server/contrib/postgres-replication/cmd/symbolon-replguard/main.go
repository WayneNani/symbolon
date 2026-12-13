// Command symbolon-replguard keeps synchronous streaming replication of the Symbolon database from blocking writes
// for long (package replguard next to it). It runs next to the primary, connects to it as the role repl_guard (LOGIN,
// pg_monitor, ALTER SYSTEM on synchronous_standby_names only, EXECUTE on pg_reload_conf) and listens on nothing.
// When the synchronous standby has not confirmed for the timeout, it empties synchronous_standby_names (writes go
// on without the standby); when the standby streams again and has caught up, it sets FIRST 1 (standby) again.
//
// Not supported: this is an example in server/contrib/postgres-replication (README.md there), not part of
// Symbolon's releases or image, without a compatibility promise and outside the project's security reviews and
// formal models. Review and test it for your own setup before use; for production HA use Patroni or CloudNativePG.
//
// Usage:
//
//	symbolon-replguard [run]   run the guard until SIGTERM or SIGINT (exit 0), 1 on a configuration error
//	symbolon-replguard status  print the state file in one line: exit 0 sync, 1 degraded or restoring,
//	                           2 missing, unreadable or stale (the guard is not running or cannot see the primary)
//	symbolon-replguard help    print the usage and the notice above (exit 0)
//
// Configuration (environment; the password via PGPASSFILE or the URL's own mechanisms, never on the command line):
//
//	SYMBOLON_REPLGUARD_DATABASE_URL  role repl_guard on the primary, sslmode=verify-full (required for run)
//	SYMBOLON_INSECURE_DB             "true" allows a database URL without verify-full (local development only)
//	SYMBOLON_REPLGUARD_STANDBY       application_name of the standby, [a-z0-9_]{1,63}; default symbolon_standby
//	SYMBOLON_REPLGUARD_TIMEOUT       unconfirmed this long → asynchronous; 2s..60s, default 7s
//	SYMBOLON_REPLGUARD_INTERVAL      observation interval; 200ms..5s and below the timeout, default 1s
//	SYMBOLON_REPLGUARD_STATE         absolute path of the JSON state file (required)
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/WayneNani/symbolon/server/contrib/postgres-replication/replguard"
	"github.com/WayneNani/symbolon/server/internal/telemetry"
)

func main() {
	os.Exit(realMain(context.Background(), os.Args[1:], os.Getenv, os.ReadFile, os.Stdout, os.Stderr, ticker, time.Now))
}

func ticker(d time.Duration) (<-chan time.Time, func()) {
	t := time.NewTicker(d)
	return t.C, t.Stop
}

// usage is printed by help and, with the exit code of an unknown state, for an unknown command.
const usage = `usage: symbolon-replguard [run|status|help]

symbolon-replguard is a starting point, not a supported part of Symbolon: it is not in Symbolon's releases or
image, has no compatibility promise and is not covered by the project's security reviews or formal models. Review
and test it for your own setup before you use it. Failover is manual: nothing promotes the standby. While the
primary runs degraded (asynchronous after 7 s without a standby confirmation by default, synchronous again once the
standby's lag has stayed at most 16 MiB for 5 s), the standby may lack acknowledged commits, and promoting it then
loses them. For production high availability use an established tool, such as Patroni with synchronous_mode or
CloudNativePG on Kubernetes. Details: server/contrib/postgres-replication/README.md in the Symbolon repository.
`

// notice is logged once at the start of run.
const notice = "symbolon-replguard is an unsupported example (server/contrib/postgres-replication): not part of " +
	"Symbolon's releases, no compatibility promise, not covered by its security reviews; review and test it for " +
	"your own setup, failover is manual"

// realMain runs the command in args and returns the exit code.
func realMain(ctx context.Context, args []string, getenv func(string) string, readFile func(string) ([]byte, error),
	stdout, stderr io.Writer, ticks func(time.Duration) (<-chan time.Time, func()), now func() time.Time) int {
	switch command(args) {
	case "run":
		return run(ctx, getenv, stderr, ticks)
	case "status":
		return status(getenv, readFile, stdout, now)
	case "help", "-h", "--help":
		_, _ = fmt.Fprint(stdout, usage)
		return 0
	default:
		_, _ = fmt.Fprint(stderr, usage)
		return replguard.StatusUnknown
	}
}

// command is the subcommand: run without arguments, "" for more than one.
func command(args []string) string {
	switch len(args) {
	case 0:
		return "run"
	case 1:
		return args[0]
	default:
		return ""
	}
}

type config struct {
	dbURL      string
	insecureDB bool
	standby    string
	timeout    time.Duration
	interval   time.Duration
	state      string
}

var (
	errConfig = errors.New("configuration")
	errRange  = errors.New("out of range")
)

// Defaults and bounds of the configuration.
const (
	defaultStandby  = "symbolon_standby"
	defaultTimeout  = 7 * time.Second
	minTimeout      = 2 * time.Second
	maxTimeout      = 60 * time.Second
	defaultInterval = time.Second
	minInterval     = 200 * time.Millisecond
	maxInterval     = 5 * time.Second
)

// loadConfig reads and checks the environment; the database URL only for run. Errors name the variable, never the
// URL.
func loadConfig(getenv func(string) string, needDB bool) (config, error) {
	c := config{dbURL: getenv("SYMBOLON_REPLGUARD_DATABASE_URL"), insecureDB: getenv("SYMBOLON_INSECURE_DB") == "true",
		standby: getenv("SYMBOLON_REPLGUARD_STANDBY"), state: getenv("SYMBOLON_REPLGUARD_STATE")}
	if needDB {
		if c.dbURL == "" {
			return c, fmt.Errorf("%w: SYMBOLON_REPLGUARD_DATABASE_URL is required", errConfig)
		}
	}
	if c.standby == "" {
		c.standby = defaultStandby
	}
	if replguard.CheckStandby(c.standby) != nil {
		return c, fmt.Errorf("%w: SYMBOLON_REPLGUARD_STANDBY must be 1 to 63 of [a-z0-9_]", errConfig)
	}
	var err error
	if c.timeout, err = duration(getenv("SYMBOLON_REPLGUARD_TIMEOUT"), defaultTimeout, minTimeout, maxTimeout); err != nil {
		return c, fmt.Errorf("%w: SYMBOLON_REPLGUARD_TIMEOUT must be a duration from 2s to 60s: %w", errConfig, err)
	}
	if c.interval, err = duration(getenv("SYMBOLON_REPLGUARD_INTERVAL"), defaultInterval, minInterval, maxInterval); err != nil {
		return c, fmt.Errorf("%w: SYMBOLON_REPLGUARD_INTERVAL must be a duration from 200ms to 5s: %w", errConfig, err)
	}
	if c.interval >= c.timeout {
		return c, fmt.Errorf("%w: SYMBOLON_REPLGUARD_INTERVAL must be shorter than SYMBOLON_REPLGUARD_TIMEOUT", errConfig)
	}
	if !filepath.IsAbs(c.state) {
		return c, fmt.Errorf("%w: SYMBOLON_REPLGUARD_STATE must be an absolute path", errConfig)
	}
	return c, nil
}

// duration reads a Go duration ("7s", "500ms") within [lo, hi]; "" is def.
func duration(v string, def, lo, hi time.Duration) (time.Duration, error) {
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, err
	}
	if d < lo {
		return 0, errRange
	}
	if d > hi {
		return 0, errRange
	}
	return d, nil
}

// run runs the guard until ctx ends or SIGTERM/SIGINT arrives.
func run(ctx context.Context, getenv func(string) string, stderr io.Writer,
	ticks func(time.Duration) (<-chan time.Time, func())) int {
	log := telemetry.NewLogger(stderr)
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.WarnContext(ctx, notice)
	cfg, err := loadConfig(getenv, true)
	if err != nil {
		log.Error("replication guard stopped", "err", err)
		return 1
	}
	db, err := replguard.OpenPG(ctx, cfg.dbURL, !cfg.insecureDB)
	if err != nil {
		log.Error("replication guard stopped", "err", fmt.Errorf("database: %w", err))
		return 1
	}
	defer db.Close()
	g := &replguard.Guard{DB: db, Standby: cfg.standby, StatePath: cfg.state, Log: log,
		Params: replguard.Params{Timeout: cfg.timeout, CatchUp: replguard.DefaultCatchUp, MaxLag: replguard.DefaultMaxLag}}
	log.InfoContext(ctx, "replication guard running", "standby", cfg.standby, "timeout", cfg.timeout.String(),
		"interval", cfg.interval.String(), "state_file", cfg.state)
	t, stopTicks := ticks(cfg.interval)
	defer stopTicks()
	g.Run(ctx, t)
	log.InfoContext(context.Background(), "replication guard stopped")
	return 0
}

// status prints the state file in one line and returns its exit code.
func status(getenv func(string) string, readFile func(string) ([]byte, error), stdout io.Writer,
	now func() time.Time) int {
	cfg, err := loadConfig(getenv, false)
	if err != nil {
		_, _ = fmt.Fprintln(stdout, "unknown:", err)
		return replguard.StatusUnknown
	}
	data, err := readFile(cfg.state)
	code, line := replguard.Status(data, err, now(), cfg.interval)
	_, _ = fmt.Fprintln(stdout, line)
	return code
}
