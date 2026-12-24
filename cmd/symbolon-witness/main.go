// Command symbolon-witness watches the transparency log of one Symbolon server and co-signs every checkpoint of its log
// key that extends the newest one it co-signed before (spec/20 §4, WI-1…WI-6). It has no database, no accounts and no
// listening socket: it polls the server's public API and uploads its co-signatures there. Its whole state is a key
// seed and one state file in its directory.
//
//	symbolon-witness init --dir DIR --server https://vault.example.org --name NAME --log-vkey KEY
//	                                                  create the keys and print them in one line
//	symbolon-witness keys --dir DIR                   print the verifier keys
//	symbolon-witness run --dir DIR [--interval 5m]    poll until stopped (SIGINT, SIGTERM)
//
// NAME is the witness's own, such as witness.example.net/alice; KEY is the log's verifier key from the operator of the
// Symbolon server, who lists the printed line in SYMBOLON_WITNESSES; users configure the keys with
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
	"strings"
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
		fmt.Fprintln(stderr, "usage: symbolon-witness init|keys|run --dir DIR [...]")
		return 2
	}
	fs := flag.NewFlagSet("symbolon-witness "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "witness directory (key and state)")
	server := fs.String("server", "", "server origin, e.g. https://vault.example.org (init)")
	name := fs.String("name", "", "name of the witness, e.g. witness.example.net/alice (init)")
	logKey := fs.String("log-vkey", "", "verifier key of the server's log (init)")
	interval := fs.Duration("interval", 5*time.Minute, "poll interval (run)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if *dir == "" {
		fmt.Fprintln(stderr, "--dir is required")
		return 2
	}
	var err error
	switch args[0] {
	case "init":
		if _, err = dial(*server); err != nil { // checks the URL's form
			break
		}
		var w *witness.Witness
		if w, err = witness.Init(*dir, *server, *name, *logKey); err == nil {
			fmt.Fprintln(stdout, strings.Join(w.VerifierKeys(), " "))
		}
	case "keys":
		var w *witness.Witness
		if w, err = witness.Load(*dir); err == nil {
			fmt.Fprintln(stdout, strings.Join(w.VerifierKeys(), " "))
		}
	case "run":
		err = run(ctx, *dir, max(*interval, minInterval), stderr, dial)
	default:
		err = errUsage
	}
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

var errUsage = errors.New("usage: symbolon-witness init --server URL --name NAME --log-vkey KEY | keys | run [--interval D], " +
	"each with --dir DIR")

func run(ctx context.Context, dir string, interval time.Duration, stderr io.Writer,
	dial func(string) (witness.Server, error)) error {
	w, err := witness.Load(dir)
	if err != nil {
		return err
	}
	if w.Server, err = dial(w.ServerURL()); err != nil {
		return err
	}
	w.Now, w.Log = time.Now, slog.New(slog.NewTextHandler(stderr, nil))
	c := w.Checkpoint()
	w.Log.InfoContext(ctx, "witness running", "server", w.ServerURL(), "origin", c.Origin, "size", c.Size)
	t := time.NewTicker(interval)
	defer t.Stop()
	w.Run(ctx, t.C)
	return nil
}
