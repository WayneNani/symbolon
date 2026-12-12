// Command symbolon-proxy is the egress proxy of an AI agent's sandbox (spec/23 §6, AP 4.6): it holds the agent
// identity, asks the owner's devices for a decision per secret, destination and window, and puts the credential
// into the request only on its way to an allow-listed host. The logic is in internal/agentproxy; this file only
// wires the Connect client of core/client as the agent's transport.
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
	"github.com/WayneNani/symbolon/internal/agentclient"
	"github.com/WayneNani/symbolon/internal/agentproxy"
	"github.com/WayneNani/symbolon/internal/agentsock"
)

func main() {
	// Not dumpable, no core dump (09 SA-21, 23 PX-16): the proxy holds the secrets' values and the private keys of
	// its SSH grants in memory; another process of the proxy's user cannot ptrace it. Best effort, as symbolon-nm.
	_ = agentsock.Harden()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := agentproxy.Main(ctx, os.Args[1:], agentproxy.Env{Getenv: os.Getenv, Stdout: os.Stdout, Stderr: os.Stderr,
		Now: time.Now, Dial: dial})
	stop()
	os.Exit(code)
}

// dial signs the agent identity in as a machine (05 §17 SV-9).
func dial(ctx context.Context, server string, roots *x509.CertPool, account logs.ID,
	id *machine.Identity) (agentclient.Transport, error) {
	cl, err := client.New(client.Config{Server: server, RootCAs: roots})
	if err != nil {
		return nil, err
	}
	return cl.SignInMachine(ctx, account, id.ID(), id.Keys())
}
