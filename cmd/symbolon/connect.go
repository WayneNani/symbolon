package main

import (
	"context"
	"fmt"
	"net/http"

	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
)

// Conn is a transport bound to a session of one account, plus the account-management calls that are not part of
// sync.Transport.
type Conn interface {
	sync.Transport
	// RevokeAuthority revokes an authority at the server and ends its sessions (05 §4 step 9, §6).
	RevokeAuthority(ctx context.Context, authority logs.ID) error
	// GrantMachine gives a machine server-side read access to a vault (05 §10 step 2). The grant in the vault log
	// is what clients check; this is only the server's access control.
	GrantMachine(ctx context.Context, vault, machine logs.ID) error
}

// Connector is how the CLI reaches a server. The commands depend only on this interface and on sync.Transport;
// newConnector wires core/client, tests wire testing/harness/memserver.
type Connector interface {
	// Anonymous returns a transport for the public operations: CreatePairing, TakePairingResponse, FetchRecovery.
	Anonymous(ctx context.Context, server string) (sync.Transport, error)
	// SignIn returns a session of account signed in by a registered authority (05 §17 SV-2).
	SignIn(ctx context.Context, server string, account, authority logs.ID, keys *crypto.AuthorityKeys) (Conn, error)
	// CreateAccount creates the account of a genesis entry with an invite and returns the first device's session
	// (05 §1 step 6, SV-4).
	CreateAccount(ctx context.Context, server, invite, handle string, genesis *logs.Entry,
		keys *crypto.AuthorityKeys) (Conn, error)
	// Resolve returns the account id of a handle.
	Resolve(ctx context.Context, server, handle string) (logs.ID, error)
	// Joining returns the transport a new device uses during pairing (05 §3): anonymous for the rendezvous and
	// signed in as the new device (registered by the existing device, PR-5) to fetch the account log.
	Joining(ctx context.Context, server string, account logs.ID) (Conn, error)
	// DialMachine returns a machine session (05 §10 step 3). Network failures must match machine.ErrUnreachable
	// so that the machine may use its cache (MS-3); every other failure fails closed.
	DialMachine(ctx context.Context, server string, id *machine.Identity) (sync.Transport, error)
}

// Phase-1 gaps of the network path (docs/cli.md "Grenzen"): they fail with these errors in production builds; the
// flows themselves are tested end to end against memserver.
const (
	errJoinNetwork cliError = "pairing over the network needs core/sync.FinishPairing to take the anonymous " +
		"rendezvous transport and the new device's session separately (phase-1 gap); use 'symbolon recover'"
	errMachineNetwork cliError = "the server has no machine sessions and no machine grants yet (phase 1)"
)

// defaultConnector returns the production connector over core/client.
func defaultConnector() Connector { return clientConnector{} }

// clientConnector connects with core/client; rt replaces the HTTP transport in tests.
type clientConnector struct{ rt http.RoundTripper }

func (c clientConnector) client(server string) (*client.Client, error) {
	return client.New(client.Config{Server: server, RoundTripper: c.rt})
}

func (c clientConnector) Anonymous(_ context.Context, server string) (sync.Transport, error) {
	cl, err := c.client(server)
	if err != nil {
		return nil, err
	}
	return cl.Anonymous(), nil
}

func (c clientConnector) SignIn(ctx context.Context, server string, account, authority logs.ID,
	keys *crypto.AuthorityKeys) (Conn, error) {
	cl, err := c.client(server)
	if err != nil {
		return nil, err
	}
	s, err := cl.SignIn(ctx, account, authority, keys)
	if err != nil {
		return nil, err
	}
	return clientConn{s}, nil
}

func (c clientConnector) CreateAccount(ctx context.Context, server, invite, handle string, genesis *logs.Entry,
	keys *crypto.AuthorityKeys) (Conn, error) {
	cl, err := c.client(server)
	if err != nil {
		return nil, err
	}
	s, err := cl.CreateAccount(ctx, invite, handle, genesis, keys)
	if err != nil {
		return nil, err
	}
	return clientConn{s}, nil
}

func (c clientConnector) Resolve(ctx context.Context, server, handle string) (logs.ID, error) {
	cl, err := c.client(server)
	if err != nil {
		return logs.ID{}, err
	}
	return cl.ResolveAccount(ctx, handle)
}

func (clientConnector) Joining(context.Context, string, logs.ID) (Conn, error) {
	return nil, errJoinNetwork
}

func (clientConnector) DialMachine(context.Context, string, *machine.Identity) (sync.Transport, error) {
	return nil, errMachineNetwork
}

// clientConn adapts a core/client session to Conn.
type clientConn struct{ *client.Session }

func (clientConn) GrantMachine(context.Context, logs.ID, logs.ID) error {
	return fmt.Errorf("%w: %s", client.ErrUnimplemented, errMachineNetwork)
}
