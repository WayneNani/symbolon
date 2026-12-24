// Command symbolon-eso is the Kubernetes provider of Symbolon (spec/21-kubernetes.md, AP 4.5): a Symbolon machine
// that answers the External Secrets Operator's webhook provider with single values. The logic is in internal/eso;
// this file only wires the Connect client of core/client as the machine's transport.
//
//	symbolon-eso                       run the service (configuration: docs/kubernetes.md)
//	symbolon-eso healthcheck live|ready  exec probe against the loopback health listener
//	symbolon-eso hash-token < token    print the SHA-256 of a token for the configuration
package main

import (
	"context"
	"crypto/x509"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/agentsock"
	"github.com/WayneNani/symbolon/internal/eso"
)

func main() {
	agentsock.HardenOrWarn(os.Stderr, "symbolon-eso") // 09 SA-21: the machine's keys and the served secrets
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := eso.Main(ctx, os.Args[1:], eso.Env{Getenv: os.Getenv, Stdin: os.Stdin, Stdout: os.Stdout,
		Stderr: os.Stderr, Now: time.Now, Dial: dial})
	stop()
	os.Exit(code)
}

// dial signs the machine in (05 §17 SV-9).
func dial(ctx context.Context, server string, roots *x509.CertPool, account logs.ID,
	id *machine.Identity) (sync.Transport, error) {
	return client.DialMachine(ctx, server, roots, account, id)
}
