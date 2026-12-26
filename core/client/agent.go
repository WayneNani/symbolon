package client

import (
	"context"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/sync"
)

// AI agents (spec/23 §3.1, AgentService). Everything the server returns is untrusted: devices check requests with
// core/agent against the agent record (AG-9), agents check decisions against their own pending request (AG-12).

var _ sync.AgentTransport = (*Session)(nil)

// maxAgentListed bounds the requests of one listing (the server keeps at most 32 open requests per account).
const maxAgentListed = 32

// ListAgentRequests implements sync.AgentTransport. More than maxAgentListed requests or a malformed id is
// ErrProtocol.
func (s *Session) ListAgentRequests(ctx context.Context) ([]sync.AgentListing, error) {
	r, err := unary(ctx, s, s.svc.agents.ListAgentRequests, &symbolonv1.ListAgentRequestsRequest{})
	if err != nil {
		return nil, err
	}
	if len(r.GetRequests()) > maxAgentListed {
		return nil, ErrProtocol
	}
	out := make([]sync.AgentListing, 0, len(r.GetRequests()))
	for _, a := range r.GetRequests() {
		id, err := toID(a.GetRequestId())
		if err != nil {
			return nil, err
		}
		m, err := toID(a.GetMachineId())
		if err != nil {
			return nil, err
		}
		out = append(out, sync.AgentListing{ID: id, Machine: m, Envelope: a.GetEnvelope(),
			Created: unix(a.GetCreatedAt().AsTime().Unix())})
	}
	return out, nil
}

// PutAgentDecision implements sync.AgentTransport.
func (s *Session) PutAgentDecision(ctx context.Context, request sync.ID, envelope []byte) error {
	_, err := unary(ctx, s, s.svc.agents.PutAgentDecision, &symbolonv1.PutAgentDecisionRequest{RequestId: request[:],
		Envelope: envelope})
	return err
}

// AgentBundle implements sync.AgentTransport: the bundle the server lists for a machine of the own account that is
// not revoked; any other machine is sync.ErrNotFound.
func (s *Session) AgentBundle(ctx context.Context, machine sync.ID) (*crypto.Bundle, error) {
	list, err := s.ListMachines(ctx)
	if err != nil {
		return nil, err
	}
	for _, m := range list {
		if m.Machine == machine && !m.Revoked {
			return m.Bundle, nil
		}
	}
	return nil, sync.ErrNotFound
}

// CreateAgentRequest stores a request envelope of this machine under its request id (spec/23 AG-7), with the hint for
// the push pings of the account's devices (AG-29), nil without one.
func (m *MachineSession) CreateAgentRequest(ctx context.Context, request sync.ID, envelope, hint []byte) error {
	s := m.s
	_, err := unary(ctx, s, s.svc.agents.CreateAgentRequest, &symbolonv1.CreateAgentRequestRequest{
		RequestId: request[:], Envelope: envelope, Hint: hint})
	return err
}

// GetAgentDecision returns the decision envelope of one of this machine's requests once a device stored it.
func (m *MachineSession) GetAgentDecision(ctx context.Context, request sync.ID) (bool, []byte, error) {
	s := m.s
	r, err := unary(ctx, s, s.svc.agents.GetAgentDecision, &symbolonv1.GetAgentDecisionRequest{RequestId: request[:]})
	if err != nil {
		return false, nil, err
	}
	return r.GetReady(), r.GetEnvelope(), nil
}
