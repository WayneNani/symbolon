package client

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
)

// Machines (spec/05 §10, MA-1…MA-7): the machine's rendezvous calls, the admin device's machine calls on a
// Session, and MachineSession, the read-only transport of a machine.

const (
	maxMachineRequest  = 8 << 10
	maxMachineResponse = 1 << 10
	machinePage        = 64
)

// OpenMachineWindow opens (or renews) the machine window of the own account for 10 minutes (spec/05 MA-7): only
// while it is open does the server take machine requests for the account.
func (s *Session) OpenMachineWindow(ctx context.Context) error {
	_, err := unary(ctx, s, s.svc.machine.OpenMachineWindow, &symbolonv1.OpenMachineWindowRequest{})
	return err
}

// CreateMachineRequest stores a machine's request for the owner account (public, spec/05 §10 step 1) and returns
// the poll token. Without an open machine window of the account (MA-7) it fails with sync.ErrForbidden.
func (s *Session) CreateMachineRequest(ctx context.Context, account, machine sync.ID, request []byte) ([]byte, error) {
	if err := checkSize(request, maxMachineRequest); err != nil {
		return nil, err
	}
	res, err := unary(ctx, s, s.svc.machine.CreateMachineRequest, &symbolonv1.CreateMachineRequestRequest{
		AccountId: account[:], MachineId: machine[:], Request: request})
	if err != nil {
		return nil, err
	}
	return pollToken(res.GetPollToken())
}

// TakeMachineResponse returns the admin's response once it exists (public, needs the poll token).
func (s *Session) TakeMachineResponse(ctx context.Context, machine sync.ID, poll []byte) (bool, []byte, error) {
	res, err := unary(ctx, s, s.svc.machine.TakeMachineResponse, &symbolonv1.TakeMachineResponseRequest{
		MachineId: machine[:], PollToken: poll})
	if err != nil {
		return false, nil, err
	}
	return res.GetReady(), res.GetResponse(), nil
}

// MachineRequest is an open machine request of the own account: the machine id and the opaque request.
type MachineRequest struct {
	Machine sync.ID
	Request []byte
}

// ListMachineRequests returns the open machine requests of the own account.
func (s *Session) ListMachineRequests(ctx context.Context) ([]MachineRequest, error) {
	res, err := unary(ctx, s, s.svc.machine.ListMachineRequests, &symbolonv1.ListMachineRequestsRequest{})
	if err != nil {
		return nil, err
	}
	out := make([]MachineRequest, 0, len(res.GetRequests()))
	for _, r := range res.GetRequests() {
		id, err := toID(r.GetMachineId())
		if err != nil {
			return nil, err
		}
		out = append(out, MachineRequest{Machine: id, Request: r.GetRequest()})
	}
	return out, nil
}

// CompleteMachineRequest stores the response to a machine request of the own account, once.
func (s *Session) CompleteMachineRequest(ctx context.Context, machine sync.ID, response []byte) error {
	if err := checkSize(response, maxMachineResponse); err != nil {
		return err
	}
	_, err := unary(ctx, s, s.svc.machine.CompleteMachineRequest, &symbolonv1.CompleteMachineRequestRequest{
		MachineId: machine[:], Response: response})
	return err
}

// RegisterMachine records a machine bundle for the own account after the fingerprint comparison (MA-1).
func (s *Session) RegisterMachine(ctx context.Context, machine sync.ID, bundle *crypto.Bundle) error {
	if bundle == nil {
		return sync.ErrInvalid
	}
	_, err := unary(ctx, s, s.svc.machine.RegisterMachine, &symbolonv1.RegisterMachineRequest{MachineId: machine[:],
		Bundle: bundle.Bytes()})
	return err
}

// RegisteredMachine is a machine registered for the own account.
type RegisteredMachine struct {
	Machine sync.ID
	Bundle  *crypto.Bundle
	Revoked bool
}

// ListMachines returns the machines registered for the own account, page by page. A bundle that does not parse
// is ErrProtocol.
func (s *Session) ListMachines(ctx context.Context) ([]RegisteredMachine, error) {
	var out []RegisteredMachine
	var after []byte
	for {
		res, err := unary(ctx, s, s.svc.machine.ListMachines, &symbolonv1.ListMachinesRequest{AfterMachineId: after,
			PageSize: machinePage})
		if err != nil {
			return nil, err
		}
		next := after
		for _, m := range res.GetMachines() {
			id, err := toID(m.GetMachineId())
			if err != nil {
				return nil, err
			}
			b, err := crypto.ParseBundle(m.GetBundle())
			if err != nil {
				return nil, ErrProtocol
			}
			out = append(out, RegisteredMachine{Machine: id, Bundle: b, Revoked: m.GetRevoked()})
			next = m.GetMachineId()
		}
		again, err := more(res.GetHasMore(), len(res.GetMachines()), string(next) > string(after))
		if err != nil {
			return nil, err
		}
		if !again {
			return out, nil
		}
		after = next
	}
}

// RevokeMachine revokes a machine of the own account at the server; its sessions end.
func (s *Session) RevokeMachine(ctx context.Context, machine sync.ID) error {
	_, err := unary(ctx, s, s.svc.machine.RevokeMachine, &symbolonv1.RevokeMachineRequest{MachineId: machine[:]})
	return err
}

// GrantMachine gives a machine of the own account server-side read access to a vault the account administers
// (MA-5). The vault-log grant is what the machine checks.
func (s *Session) GrantMachine(ctx context.Context, vault, machine sync.ID) error {
	_, err := unary(ctx, s, s.svc.machine.GrantMachine, &symbolonv1.GrantMachineRequest{VaultId: vault[:],
		MachineId: machine[:]})
	return err
}

// PutMachineEnvelope stores a TK envelope for a machine granted the vault; logSeq is the seq of the vault-log entry
// it belongs to. It returns the envelope's cursor.
func (s *Session) PutMachineEnvelope(ctx context.Context, vault, machine sync.ID, logSeq uint64,
	envelope []byte) (uint64, error) {
	if err := checkSize(envelope, maxEnvelope); err != nil {
		return 0, err
	}
	id := logs.NewID()
	res, err := unary(ctx, s, s.svc.machine.PutMachineEnvelope, &symbolonv1.PutMachineEnvelopeRequest{
		VaultId: vault[:], MachineId: machine[:], EnvelopeId: id[:], LogSeq: logSeq, Payload: envelope})
	if err != nil {
		return 0, err
	}
	return res.GetCursor(), nil
}

// MachineSession is the transport of a machine (MA-4): it reads the owner's account log and the logs, heads, blobs
// and TK envelopes of the vaults granted to the machine. Every write and every other read fails with
// sync.ErrForbidden; the server refuses them as well. It signs in again with the machine's keys when the server
// ends the session. A failure to reach the server matches machine.ErrUnreachable as well as ErrUnavailable.
type MachineSession struct{ s *Session }

var _ sync.Transport = (*MachineSession)(nil)

// unreachable marks a failure to reach the server (ErrUnavailable) as machine.ErrUnreachable, the only error that lets
// a machine use its cache (07 MS-3); every other error stays as it is (fail closed).
func unreachable(err error) error {
	if errors.Is(err, ErrUnavailable) {
		return fmt.Errorf("%w: %w", machine.ErrUnreachable, err)
	}
	return err
}

// DialMachine signs the machine id of account in at server; roots replaces the system roots unless it is nil.
func DialMachine(ctx context.Context, server string, roots *x509.CertPool, account sync.ID,
	id *machine.Identity) (*MachineSession, error) {
	c, err := New(Config{Server: server, RootCAs: roots})
	if err != nil {
		return nil, err
	}
	return c.SignInMachine(ctx, account, id.ID(), id.Keys())
}

// SignInMachine signs in as a machine registered for account (spec/05 §17 SV-9): the machine's keys certify a fresh
// session key.
func (c *Client) SignInMachine(ctx context.Context, account, machine sync.ID, signer Signer) (*MachineSession, error) {
	s := c.newSession()
	s.account, s.authority, s.signer, s.machine = account, machine, signer, true
	if err := s.renew(ctx); err != nil {
		return nil, unreachable(err) // the sign-in runs over the anonymous session
	}
	return &MachineSession{s: s}, nil
}

func (s *Session) isMachine() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.machine
}

// renewMachine performs a machine sign-in with the session's signer and replaces the token and key.
func (s *Session) renewMachine(ctx context.Context) error {
	c := s.c
	account, machine := s.Account(), s.authorityID()
	begin, err := unary(ctx, c.anon, c.anon.svc.machine.BeginMachineSignIn,
		&symbolonv1.BeginMachineSignInRequest{AccountId: account[:], MachineId: machine[:]})
	if err != nil {
		return err
	}
	key := crypto.GenerateSessionKey()
	sig, err := c.signIn(s.signer, account, machine, begin.GetChallenge(), key)
	if err != nil {
		return err
	}
	res, err := unary(ctx, c.anon, c.anon.svc.machine.FinishMachineSignIn, &symbolonv1.FinishMachineSignInRequest{
		ChallengeId: begin.GetChallengeId(), Signature: sig, SessionKey: key.Public().Bytes()})
	if err != nil {
		return err
	}
	return s.set(res.GetSessionToken(), key, res.GetExpiresAt().AsTime())
}

// Account returns the machine's owner account.
func (m *MachineSession) Account() sync.ID { return m.s.Account() }

// SignOut ends the machine session.
func (m *MachineSession) SignOut(ctx context.Context) error { return m.s.SignOut(ctx) }

// Grants returns the vaults granted to the machine.
func (m *MachineSession) Grants(ctx context.Context) ([]sync.ID, error) {
	s := m.s
	res, err := unary(ctx, s, s.svc.machine.ListMachineGrants, &symbolonv1.ListMachineGrantsRequest{})
	if err != nil {
		return nil, err
	}
	out := make([]sync.ID, 0, len(res.GetVaultIds()))
	for _, b := range res.GetVaultIds() {
		id, err := toID(b)
		if err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, nil
}

// MachineEnvelopes returns all TK envelopes of the machine in a granted vault.
func (m *MachineSession) MachineEnvelopes(ctx context.Context, vault sync.ID) ([]sync.Envelope, error) {
	return m.GetVaultEnvelopes(ctx, vault, 0)
}

// GetVaultEnvelopes implements sync.Transport: the machine's TK envelopes of a granted vault after a cursor, page by
// page; LogSeq is the seq of the vault-log entry each one names (a hint, checked against the vault log by the machine).
func (m *MachineSession) GetVaultEnvelopes(ctx context.Context, vault sync.ID, after uint64) ([]sync.Envelope, error) {
	s := m.s
	p := s.pager()
	var out []sync.Envelope
	for {
		res, err := unary(ctx, s, s.svc.machine.GetMachineEnvelopes, &symbolonv1.GetMachineEnvelopesRequest{
			VaultId: vault[:], AfterCursor: after, PageSize: envelopePage})
		if err != nil {
			return nil, err
		}
		next := after
		for _, e := range res.GetEnvelopes() {
			id, err := toID(e.GetEnvelopeId())
			if err != nil {
				return nil, err
			}
			if err := p.add(len(e.GetPayload())); err != nil {
				return nil, err
			}
			seq := e.GetLogSeq()
			out = append(out, sync.Envelope{ID: id, LogSeq: &seq, Payload: e.GetPayload(), Cursor: e.GetCursor()})
			next = e.GetCursor()
		}
		again, err := more(res.GetHasMore(), len(res.GetEnvelopes()), next > after)
		if err != nil {
			return nil, err
		}
		if !again {
			return out, nil
		}
		after = next
	}
}

// GetLog implements sync.Transport: the owner's account log and the logs of granted vaults.
func (m *MachineSession) GetLog(ctx context.Context, log logs.LogID, from uint64) ([][]byte, error) {
	s := m.s
	switch log.Kind {
	case logs.KindAccount:
		if log.ID != s.Account() {
			return nil, sync.ErrForbidden
		}
		return s.collectLog(from, func(seq uint64) ([]*symbolonv1.LogEntry, bool, error) {
			r, err := unary(ctx, s, s.svc.machine.GetOwnerLog, &symbolonv1.GetOwnerLogRequest{FromSeq: seq, PageSize: logPage})
			return r.GetEntries(), r.GetHasMore(), err
		})
	case logs.KindVault:
		return s.collectLog(from, func(seq uint64) ([]*symbolonv1.LogEntry, bool, error) {
			r, err := unary(ctx, s, s.svc.machine.GetGrantedVaultLog, &symbolonv1.GetGrantedVaultLogRequest{
				VaultId: log.ID[:], FromSeq: seq, PageSize: logPage})
			return r.GetEntries(), r.GetHasMore(), err
		})
	default:
		return nil, sync.ErrForbidden
	}
}

// GetHeads implements sync.Transport for a granted vault. Binds stays false: a machine appends no entries.
func (m *MachineSession) GetHeads(ctx context.Context, vault sync.ID, from uint64) (sync.HeadPage, error) {
	s := m.s
	return s.collectHeads(from, func(seq uint64) ([]*symbolonv1.Head, bool, error) {
		r, err := unary(ctx, s, s.svc.machine.GetGrantedHeads, &symbolonv1.GetGrantedHeadsRequest{VaultId: vault[:],
			FromSeq: seq, PageSize: logPage})
		return r.GetHeads(), r.GetHasMore(), err
	})
}

// GetBlobs implements sync.Transport for a granted vault, eight revisions per request.
func (m *MachineSession) GetBlobs(ctx context.Context, vault sync.ID, refs []sync.BlobRef) ([]sync.BlobData, error) {
	s := m.s
	return s.collectBlobs(refs, func(batch []*symbolonv1.ItemRef) ([]*symbolonv1.ItemBlob, error) {
		r, err := unary(ctx, s, s.svc.machine.GetGrantedItemBlobs, &symbolonv1.GetGrantedItemBlobsRequest{
			VaultId: vault[:], Refs: batch})
		return r.GetBlobs(), err
	})
}

// The write operations and the reads of devices are not available to machines (MA-4).

// AppendLog implements sync.Transport: forbidden.
func (*MachineSession) AppendLog(context.Context, logs.LogID, sync.Append) error {
	return sync.ErrForbidden
}

// CreateVault implements sync.Transport: forbidden.
func (*MachineSession) CreateVault(context.Context, sync.ID) error { return sync.ErrForbidden }

// PutHead implements sync.Transport: forbidden.
func (*MachineSession) PutHead(context.Context, sync.ID, sync.HeadAppend) error {
	return sync.ErrForbidden
}

// PutBlob implements sync.Transport: forbidden.
func (*MachineSession) PutBlob(context.Context, sync.ID, sync.BlobData) error {
	return sync.ErrForbidden
}

// PutEnvelope implements sync.Transport: forbidden.
func (*MachineSession) PutEnvelope(context.Context, sync.Envelope) (uint64, error) {
	return 0, sync.ErrForbidden
}

// GetEnvelopes implements sync.Transport: forbidden (machines read their envelopes with GetVaultEnvelopes).
func (*MachineSession) GetEnvelopes(context.Context, []byte, uint64) ([]sync.Envelope, error) {
	return nil, sync.ErrForbidden
}

// FetchRecovery implements sync.Transport: forbidden.
func (*MachineSession) FetchRecovery(context.Context, string) (sync.RecoveryMaterial, error) {
	return sync.RecoveryMaterial{}, sync.ErrForbidden
}

// OpenPairingWindow implements sync.Transport: forbidden.
func (*MachineSession) OpenPairingWindow(context.Context) error { return sync.ErrForbidden }

// CreatePairing implements sync.Transport: forbidden.
func (*MachineSession) CreatePairing(context.Context, sync.ID, sync.ID, []byte) ([]byte, error) {
	return nil, sync.ErrForbidden
}

// GetPairingRequest implements sync.Transport: forbidden.
func (*MachineSession) GetPairingRequest(context.Context, sync.ID) ([]byte, error) {
	return nil, sync.ErrForbidden
}

// CompletePairing implements sync.Transport: forbidden.
func (*MachineSession) CompletePairing(context.Context, sync.ID, []byte) error {
	return sync.ErrForbidden
}

// TakePairingResponse implements sync.Transport: forbidden.
func (*MachineSession) TakePairingResponse(context.Context, sync.ID, []byte) (bool, []byte, error) {
	return false, nil, sync.ErrForbidden
}

// CreateConfirmation implements sync.Transport: forbidden.
func (*MachineSession) CreateConfirmation(context.Context, sync.ID, []byte) ([]byte, error) {
	return nil, sync.ErrForbidden
}

// GetConfirmationRequest implements sync.Transport: forbidden.
func (*MachineSession) GetConfirmationRequest(context.Context, sync.ID) ([]byte, error) {
	return nil, sync.ErrForbidden
}

// CompleteConfirmation implements sync.Transport: forbidden.
func (*MachineSession) CompleteConfirmation(context.Context, sync.ID, []byte) error {
	return sync.ErrForbidden
}

// TakeConfirmationResponse implements sync.Transport: forbidden.
func (*MachineSession) TakeConfirmationResponse(context.Context, sync.ID, []byte) (bool, []byte, error) {
	return false, nil, sync.ErrForbidden
}

// PutGossip implements sync.Transport: forbidden.
func (*MachineSession) PutGossip(context.Context, []byte) error { return sync.ErrForbidden }

// GetGossip implements sync.Transport: forbidden.
func (*MachineSession) GetGossip(context.Context) ([][]byte, error) { return nil, sync.ErrForbidden }
