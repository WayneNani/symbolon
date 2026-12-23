package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
)

// Conn is a transport bound to a session of one account, plus the account-management and machine calls that are
// not part of sync.Transport (*client.Session implements them).
type Conn interface {
	sync.Transport
	// EmergencyService (spec/12 §8): setups, requests, vetoes and releases.
	sync.EmergencyTransport
	// AccessService (spec/15 §4): access and break-glass requests.
	sync.AccessTransport
	// Attachment chunks and the item purge (spec/04 §4.1, TR-5).
	sync.AttachmentTransport
	// TransparencyService (spec/20): tree head, leaves and consistency proofs.
	sync.TransparencyTransport
	// IdPService (spec/24): the server's mirror of the IdP policy, vault links and logins.
	sync.IdPTransport
	// ListAuthorities lists what can sign in to the account (02 LC-2, 05 RV-8).
	sync.RegistrationTransport
	// RevokeAuthority revokes an authority at the server and ends its sessions (05 §4 step 9, §6).
	RevokeAuthority(ctx context.Context, authority logs.ID) error
	// RevokeCredential removes a login-only passkey credential at the server and ends its sessions (05 RV-6).
	RevokeCredential(ctx context.Context, credential []byte) error
	// OpenMachineWindow opens the account's machine window for 10 minutes (05 MA-7): only while it is open does the
	// server take machine requests for the account.
	OpenMachineWindow(ctx context.Context) error
	// ListMachineRequests returns the open machine requests of the account (05 §10 step 2).
	ListMachineRequests(ctx context.Context) ([]client.MachineRequest, error)
	// CompleteMachineRequest answers a machine request (a hint for the machine, MA-2).
	CompleteMachineRequest(ctx context.Context, machine logs.ID, response []byte) error
	// RegisterMachine registers a machine bundle after the fingerprint comparison (MA-1).
	RegisterMachine(ctx context.Context, machine logs.ID, bundle *crypto.Bundle) error
	// ListMachines returns the machines registered for the account.
	ListMachines(ctx context.Context) ([]client.RegisteredMachine, error)
	// RevokeMachine revokes a machine of the account at the server; its sessions end.
	RevokeMachine(ctx context.Context, machine logs.ID) error
	// AgentService (spec/23 §3.1): the account side of agent requests.
	sync.AgentTransport
	// GrantMachine gives a machine server-side read access to a vault (MA-5). The grant in the vault log is what
	// the machine checks; this is only the server's access control.
	GrantMachine(ctx context.Context, vault, machine logs.ID) error
	// PutMachineEnvelope stores the machine's TK envelope of a vault-log entry.
	PutMachineEnvelope(ctx context.Context, vault, machine logs.ID, logSeq uint64, envelope []byte) (uint64, error)
	// CreateShareLink stores a share link of the account (spec/08 §5); mail is the sealed address of a link with
	// email (spec/18 §10), nil otherwise.
	CreateShareLink(ctx context.Context, id logs.ID, meta, blob, verifier, mail []byte) error
	// ListShareLinks returns the account's share links as the server reports them.
	ListShareLinks(ctx context.Context) ([]client.ShareLinkInfo, error)
	// RevokeShareLink ends a share link of the account at the server.
	RevokeShareLink(ctx context.Context, id logs.ID) error
	// CreateRequestLink stores a request link of the account (spec/18 §7); mail as for CreateShareLink.
	CreateRequestLink(ctx context.Context, id logs.ID, terms, blob, verifier, state, mail []byte) error
	// ListRequestLinks returns the account's request links as the server reports them.
	ListRequestLinks(ctx context.Context) ([]client.RequestLinkInfo, error)
	// RequestInbox returns the stored state of a request link and its pending submissions.
	RequestInbox(ctx context.Context, id logs.ID) ([]byte, []client.RequestSubmission, error)
	// DeleteRequestSubmission removes one pending submission.
	DeleteRequestSubmission(ctx context.Context, id logs.ID, seq uint32) error
	// RevokeRequestLink ends a request link of the account at the server.
	RevokeRequestLink(ctx context.Context, id logs.ID) error
	// DeleteAccount deletes the account with a request signed by the session's authority (05 §15.1); blockers come
	// back with client.ErrBlocked.
	DeleteAccount(ctx context.Context, handle string) ([]client.DeletionBlocker, error)
	// ExportServerData returns the account's server-side metadata as JSON (05 §15.2 EX-1).
	ExportServerData(ctx context.Context) ([]byte, error)
	// VaultAudit returns the newest access records of a vault for its admins (05 §15.3 AU-4).
	VaultAudit(ctx context.Context, vault logs.ID, limit int) ([]client.AuditRecord, error)
}

// Anon is the transport without a session (public operations) plus the machine rendezvous.
type Anon interface {
	sync.Transport
	// RelyingParty returns the RP ID the server reports (02 RI-8), only to compare it with the user's.
	RelyingParty(ctx context.Context) (string, error)
	// CreateMachineRequest stores a machine's request for the owner account and returns the poll token.
	CreateMachineRequest(ctx context.Context, account, machine logs.ID, request []byte) ([]byte, error)
	// TakeMachineResponse returns the admin's answer once it exists.
	TakeMachineResponse(ctx context.Context, machine logs.ID, poll []byte) (bool, []byte, error)
}

// MachineConn is a machine session (05 §10 MA-4, *client.MachineSession).
type MachineConn interface {
	sync.Transport
	// Grants returns the vaults granted to the machine.
	Grants(ctx context.Context) ([]logs.ID, error)
	// MachineEnvelopes returns the machine's TK envelopes of a granted vault.
	MachineEnvelopes(ctx context.Context, vault logs.ID) ([]sync.Envelope, error)
	// CreateAgentRequest and GetAgentDecision are the agent side of AgentService (spec/23 AG-7, AG-12).
	CreateAgentRequest(ctx context.Context, request logs.ID, envelope []byte) error
	GetAgentDecision(ctx context.Context, request logs.ID) (bool, []byte, error)
}

// Connector is how the CLI reaches a server. The commands depend only on this interface and on sync.Transport;
// newConnector wires core/client, tests wire testing/harness/memserver.
type Connector interface {
	// Anonymous returns a transport for the public operations: CreatePairing, TakePairingResponse, FetchRecovery,
	// the machine rendezvous.
	Anonymous(ctx context.Context, server string) (Anon, error)
	// SignIn returns a session of account signed in by a registered authority (05 §17 SV-2).
	SignIn(ctx context.Context, server string, account, authority logs.ID, keys *crypto.AuthorityKeys) (Conn, error)
	// CreateAccount creates the account of a genesis entry with an invite and returns the first device's session
	// (05 §1 step 6, SV-4).
	CreateAccount(ctx context.Context, server, invite, handle string, genesis *logs.Entry,
		keys *crypto.AuthorityKeys) (Conn, error)
	// Resolve returns the account id of a handle.
	Resolve(ctx context.Context, server, handle string) (logs.ID, error)
	// DialMachine returns a machine session of a machine registered for account (05 §17 SV-9). Network failures
	// must match machine.ErrUnreachable so that the machine may use its cache (MS-3); every other failure fails
	// closed.
	DialMachine(ctx context.Context, server string, account logs.ID, id *machine.Identity) (MachineConn, error)
}

// defaultConnector returns the production connector over core/client.
func defaultConnector() Connector { return clientConnector{} }

// clientConnector connects with core/client; rt replaces the HTTP transport in tests.
type clientConnector struct{ rt http.RoundTripper }

func (c clientConnector) client(server string) (*client.Client, error) {
	return client.New(client.Config{Server: server, RoundTripper: c.rt})
}

func (c clientConnector) Anonymous(_ context.Context, server string) (Anon, error) {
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

func (c clientConnector) DialMachine(ctx context.Context, server string, account logs.ID,
	id *machine.Identity) (MachineConn, error) {
	cl, err := c.client(server)
	if err != nil {
		return nil, err
	}
	m, err := cl.SignInMachine(ctx, account, id.ID(), id.Keys())
	if err != nil {
		return nil, unreachable(err)
	}
	return reachable{m}, nil
}

// clientConn adapts a core/client session to Conn.
type clientConn struct{ *client.Session }

// unreachable marks a failure to reach the server (client.ErrUnavailable) as machine.ErrUnreachable, the only
// error that lets a machine fall back to its cache (MS-3).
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
