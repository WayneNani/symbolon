// Command symbolon-tuf maintains Symbolon's TUF update repository (spec/16, docs/release.md): offline root and
// targets for signing with ssh-keygen -Y sign, the online snapshot and timestamp in the CI, and a client check of
// the published site. The logic is in internal/tufrepo.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"time"

	"github.com/WayneNani/symbolon/internal/agentsock/sysdep"
	"github.com/WayneNani/symbolon/internal/tufrepo"
	"github.com/WayneNani/symbolon/internal/update/trust"
)

func main() {
	// SLH-DSA private keys exist in this process during a signature (spec/16 §10.2): no core dump, no ptrace.
	if err := sysdep.Harden(); err != nil {
		fmt.Fprintln(os.Stderr, "symbolon-tuf: cannot make the process non-dumpable:", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := tufrepo.Run(ctx, os.Args[1:], tufrepo.Env{Stdout: os.Stdout, Stderr: os.Stderr, Now: time.Now,
		Trusted: trust.Root})
	stop()
	os.Exit(code)
}
