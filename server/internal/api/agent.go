package api

import (
	"context"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/server/internal/store"
)

// agentServer implements AgentService (spec/23 §3.1): signcrypted agent requests of an account's
// machines and the decisions of its devices, opaque to the server; the database enforces who may store, list,
// decide and fetch, and the limits.
type agentServer struct{ *server }

func (s agentServer) CreateAgentRequest(ctx context.Context, m *symbolonv1.CreateAgentRequestRequest) (*symbolonv1.CreateAgentRequestResponse, error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	exp, err := s.st.CreateAgentRequest(ctx, id, id16(m.GetRequestId()), m.GetEnvelope(), m.GetHint())
	return &symbolonv1.CreateAgentRequestResponse{ExpiresAt: ts(exp)}, alreadyExists(err)
}

func (s agentServer) GetAgentDecision(ctx context.Context, req *symbolonv1.GetAgentDecisionRequest) (*symbolonv1.GetAgentDecisionResponse, error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	ready, dec, err := s.st.GetAgentDecision(ctx, id, id16(req.GetRequestId()))
	return &symbolonv1.GetAgentDecisionResponse{Ready: ready, Envelope: dec}, err
}

func (s agentServer) ListAgentRequests(ctx context.Context, _ *symbolonv1.ListAgentRequestsRequest) (*symbolonv1.ListAgentRequestsResponse, error) {
	id, err := identity(ctx)
	var list []store.AgentRequest
	if err == nil {
		list, err = s.st.ListAgentRequests(ctx, id)
	}
	if err != nil {
		return nil, err
	}
	out := make([]*symbolonv1.AgentRequest, 0, len(list))
	for _, a := range list {
		out = append(out, &symbolonv1.AgentRequest{RequestId: a.ID[:], MachineId: a.Machine[:], Envelope: a.Envelope,
			CreatedAt: ts(a.Created)})
	}
	return &symbolonv1.ListAgentRequestsResponse{Requests: out}, nil
}

func (s agentServer) PutAgentDecision(ctx context.Context, m *symbolonv1.PutAgentDecisionRequest) (*symbolonv1.PutAgentDecisionResponse, error) {
	id, err := identity(ctx)
	if err == nil {
		err = s.st.PutAgentDecision(ctx, id, id16(m.GetRequestId()), m.GetEnvelope())
	}
	return &symbolonv1.PutAgentDecisionResponse{}, err
}
