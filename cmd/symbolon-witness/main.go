// Command symbolon-witness watches the transparency log of one Symbolon server and co-signs every tree head that
// extends the newest one it co-signed before (spec/20 §4, WI-1…WI-6). It has no database, no accounts and no
// listening socket: it polls the server's public API and uploads its co-signatures there. Its whole state is a key
// seed and one state file in its directory.
//
//	symbolon-witness init --dir DIR --server https://vault.example.org   create the key, print the kid
//	symbolon-witness kid --dir DIR                                       print the kid
//	symbolon-witness run --dir DIR [--interval 5m]                       poll until stopped (SIGINT, SIGTERM)
//
// The operator of the Symbolon server lists the kid in SYMBOLON_WITNESSES; users configure it with
// "symbolon transparency witness add" (docs/betrieb.md).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/internal/agentsock"
	"github.com/WayneNani/symbolon/internal/witness"
)

func main() {
	agentsock.HardenOrWarn(os.Stderr, "symbolon-witness") // 09 SA-21: the witness's signing key
	os.Exit(withSignals())
}

// withSignals ends the signal handling before main exits.
func withSignals() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return realMain(ctx, os.Args[1:], os.Stdout, os.Stderr, dial)
}

// dial returns the server's anonymous transport.
func dial(origin string) (witness.Server, error) {
	c, err := client.New(client.Config{Server: origin})
	if err != nil {
		return nil, err
	}
	return c.Anonymous(), nil
}

// minInterval bounds the poll interval from below (the server rate-limits public calls).
const minInterval = 10 * time.Second

func realMain(ctx context.Context, args []string, stdout, stderr io.Writer,
	dial func(string) (witness.Server, error)) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: symbolon-witness init|kid|run --dir DIR [...]")
		return 2
	}
	fs := flag.NewFlagSet("symbolon-witness "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "witness directory (key and state)")
	server := fs.String("server", "", "server origin, e.g. https://vault.example.org (init)")
	interval := fs.Duration("interval", 5*time.Minute, "poll interval (run)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if *dir == "" {
		fmt.Fprintln(stderr, "--dir is required")
		return 2
	}
	err := command(ctx, args[0], *dir, *server, *interval, stdout, stderr, dial)
	if errors.Is(err, errUsage) {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, "symbolon-witness:", err)
		return 1
	}
	return 0
}

var errUsage = errors.New("usage: symbolon-witness init --server ORIGIN | kid | run [--interval D], each with --dir DIR")

func command(ctx context.Context, cmd, dir, server string, interval time.Duration, stdout, stderr io.Writer,
	dial func(string) (witness.Server, error)) error {
	switch cmd {
	case "init":
		if _, err := dial(server); err != nil { // checks the origin's form
			return err
		}
		kid, err := witness.Init(dir, server)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "%s\n", kid)
		return nil
	case "kid":
		k, _, err := witness.Load(dir)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "%s\n", k.Kid())
		return nil
	case "run":
		return run(ctx, dir, max(interval, minInterval), stderr, dial)
	}
	return errUsage
}

func run(ctx context.Context, dir string, interval time.Duration, stderr io.Writer,
	dial func(string) (witness.Server, error)) error {
	k, st, err := witness.Load(dir)
	if err != nil {
		return err
	}
	srv, err := dial(st.Origin)
	if err != nil {
		return err
	}
	log := slog.New(slog.NewTextHandler(stderr, nil))
	log.InfoContext(ctx, "witness running", "server", st.Origin, "kid", k.Kid().String(), "size", st.Size)
	t := time.NewTicker(interval)
	defer t.Stop()
	w := &witness.Witness{Dir: dir, Keys: k, State: st, Server: srv, Now: time.Now, Log: log}
	w.Run(ctx, t.C)
	return nil
}
