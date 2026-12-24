// Command symbolon-broker is the broker of Symbolon (spec/22-broker.md, AP 4.1): a Symbolon machine on a host of its
// own that exchanges OIDC ID tokens of CI jobs for short-lived credentials. The logic is in internal/broker; this
// file only wires the Connect client of core/client as the machine's transport and pgroles as the Postgres driver.
//
//	symbolon-broker [-config FILE]          run the service (docs/broker.md)
//	symbolon-broker check-policy FILE       validate a policy before writing it to the vault
//	symbolon-broker audit-verify FILE       check the hash chain of an audit log
//	symbolon-broker healthcheck live|ready  ask the loopback health listener
package main

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/agentsock"
	"github.com/WayneNani/symbolon/internal/broker"
	"github.com/WayneNani/symbolon/internal/broker/pgroles"
)

func main() {
	agentsock.HardenOrWarn(os.Stderr, "symbolon-broker") // 09 SA-21: the machine's keys and the issued credentials
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := broker.Main(ctx, os.Args[1:], env())
	stop()
	os.Exit(code)
}

// env is the process environment of the service.
func env() broker.Env {
	return broker.Env{Stdout: os.Stdout, Stderr: os.Stderr, Now: time.Now, Dial: dial, DB: pgroles.DB{}}
}

// dial signs the machine in (05 §17 SV-9) and returns its session; failures to reach the server match
// machine.ErrUnreachable (MS-3).
func dial(ctx context.Context, server string, roots *x509.CertPool, account logs.ID,
	id *machine.Identity) (sync.Transport, error) {
	cl, err := client.New(client.Config{Server: server, RootCAs: roots})
	if err != nil {
		return nil, err
	}
	m, err := cl.SignInMachine(ctx, account, id.ID(), id.Keys())
	if err != nil {
		return nil, unreachable(err)
	}
	return reachable{m}, nil
}

// unreachable marks a failure to reach the server (client.ErrUnavailable) as machine.ErrUnreachable, the only
// error that lets the machine fall back to its cache (MS-3); every other error stays as it is (fail closed).
func unreachable(err error) error {
	if errors.Is(err, client.ErrUnavailable) {
		return fmt.Errorf("%w: %w", machine.ErrUnreachable, err)
	}
	return err
}

// reachable is a machine session whose read failures that mean "server unreachable" match machine.ErrUnreachable.
type reachable struct{ *client.MachineSession }

func (r reachable) GetLog(ctx context.Context, log logs.LogID, from uint64) ([][]byte, error) {
	b, err := r.MachineSession.GetLog(ctx, log, from)
	return b, unreachable(err)
}

func (r reachable) GetHeads(ctx context.Context, vault logs.ID, from uint64) (sync.HeadPage, error) {
	b, err := r.MachineSession.GetHeads(ctx, vault, from)
	return b, unreachable(err)
}

func (r reachable) GetBlobs(ctx context.Context, vault logs.ID, refs []sync.BlobRef) ([]sync.BlobData, error) {
	b, err := r.MachineSession.GetBlobs(ctx, vault, refs)
	return b, unreachable(err)
}

func (r reachable) GetVaultEnvelopes(ctx context.Context, vault logs.ID, after uint64) ([]sync.Envelope, error) {
	es, err := r.MachineSession.GetVaultEnvelopes(ctx, vault, after)
	return es, unreachable(err)
}
