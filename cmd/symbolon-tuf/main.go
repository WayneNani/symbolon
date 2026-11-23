// Command symbolon-tuf maintains Symbolon's TUF update repository (spec/16, docs/release.md): offline root and
// targets for signing with ssh-keygen -Y sign, the online snapshot and timestamp in the CI, and a client check of
// the published site. The logic is in internal/tufrepo.
package main

import (
	"context"
	"os"
	"os/signal"
	"time"

	"github.com/WayneNani/symbolon/internal/tufrepo"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := tufrepo.Run(ctx, os.Args[1:], tufrepo.Env{Stdout: os.Stdout, Stderr: os.Stderr, Now: time.Now})
	stop()
	os.Exit(code)
}
