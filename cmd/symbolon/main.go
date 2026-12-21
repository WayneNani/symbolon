// Command symbolon is the command-line client of Symbolon (docs/konzept.md §9.4, docs/cli.md): account and devices
// (init, pair, confirm, recover, devices, status), items (item, totp), secrets (vault, run, read, inject) and
// machines (machine init, approve, accept, status).
//
// Every command talks to the server only through sync.Transport (core/sync); the server is treated as an adversary
// by core/. Secrets never appear on the command line and are written to stdout only on explicit request
// (item get --reveal, read, totp). Codes and secrets are typed at a hidden prompt when stdin is a terminal.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/WayneNani/symbolon/internal/agentsock"
)

func main() {
	// Not dumpable and no core files from the start (spec/09 SA-21): most commands unlock the device.
	agentsock.HardenOrWarn(os.Stderr, "symbolon")
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], systemEnv())
	stop()
	os.Exit(code)
}
