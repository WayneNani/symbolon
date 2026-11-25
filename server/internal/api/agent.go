package api

import (
	"context"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/server/internal/store"
)

// agentServer implements AgentService (spec/23 §3.1, migration 00024): signcrypted agent requests of an account's
// machines and the decisions of its devices, opaque to the server; the database enforces who may store, list,
// decide and fetch, and the limits.
type agentServer struct{ *server }

func (s agentServer) CreateAgentRequest(ctx context.Context, req *connect.Request[symbolonv1.CreateAgentRequestRequest]) (*connect.Response[symbolonv1.CreateAgentRequestResponse], error) {
	id, err := identity(ctx)
	m := req.Msg
	var res *symbolonv1.CreateAgentRequestResponse
	if err == nil {
		exp, e := s.st.CreateAgentRequest(ctx, id, id16(m.GetRequestId()), m.GetEnvelope())
		res, err = &symbolonv1.CreateAgentRequestResponse{ExpiresAt: ts(exp)}, e
	}
	if err != nil {
		return nil, toConnect(ctx, alreadyExists(err))
	}
	return connect.NewResponse(res), nil
}

func (s agentServer) GetAgentDecision(ctx context.Context, req *connect.Request[symbolonv1.GetAgentDecisionRequest]) (*connect.Response[symbolonv1.GetAgentDecisionResponse], error) {
	id, err := identity(ctx)
	var res *symbolonv1.GetAgentDecisionResponse
	if err == nil {
		ready, dec, e := s.st.GetAgentDecision(ctx, id, id16(req.Msg.GetRequestId()))
		res, err = &symbolonv1.GetAgentDecisionResponse{Ready: ready, Envelope: dec}, e
	}
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(res), nil
}

func (s agentServer) ListAgentRequests(ctx context.Context, _ *connect.Request[symbolonv1.ListAgentRequestsRequest]) (*connect.Response[symbolonv1.ListAgentRequestsResponse], error) {
	id, err := identity(ctx)
	var list []store.AgentRequest
	if err == nil {
		list, err = s.st.ListAgentRequests(ctx, id)
	}
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	out := make([]*symbolonv1.AgentRequest, 0, len(list))
	for _, a := range list {
		out = append(out, &symbolonv1.AgentRequest{RequestId: a.ID[:], MachineId: a.Machine[:], Envelope: a.Envelope,
			CreatedAt: ts(a.Created)})
	}
	return connect.NewResponse(&symbolonv1.ListAgentRequestsResponse{Requests: out}), nil
}

func (s agentServer) PutAgentDecision(ctx context.Context, req *connect.Request[symbolonv1.PutAgentDecisionRequest]) (*connect.Response[symbolonv1.PutAgentDecisionResponse], error) {
	id, err := identity(ctx)
	m := req.Msg
	if err == nil {
		err = s.st.PutAgentDecision(ctx, id, id16(m.GetRequestId()), m.GetEnvelope())
	}
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.PutAgentDecisionResponse{}), nil
}
