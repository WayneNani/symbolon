package client_test

import (
	"context"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/api/gen/symbolon/v1/symbolonv1connect"
	"github.com/WayneNani/symbolon/core/logs"
)

// fakeAgents serves AgentService: machine sessions store and fetch, device sessions list and decide.
type fakeAgents struct{ f *fake }

var _ symbolonv1connect.AgentServiceHandler = fakeAgents{}

type fakeAgentReq struct {
	machine, account logs.ID
	envelope         []byte
	decision         []byte
}

func (a fakeAgents) CreateAgentRequest(ctx context.Context, req *connect.Request[symbolonv1.CreateAgentRequestRequest]) (*connect.Response[symbolonv1.CreateAgentRequestResponse], error) {
	s, err := a.f.machineSession(ctx)
	if err != nil {
		return nil, err
	}
	a.f.mu.Lock()
	defer a.f.mu.Unlock()
	a.f.agentReqs[id(req.Msg.GetRequestId())] = &fakeAgentReq{machine: s.authority, account: s.account,
		envelope: req.Msg.GetEnvelope()}
	return connect.NewResponse(&symbolonv1.CreateAgentRequestResponse{ExpiresAt: timestamppb.New(time.Now().Add(10 * time.Minute))}), nil
}

func (a fakeAgents) GetAgentDecision(ctx context.Context, req *connect.Request[symbolonv1.GetAgentDecisionRequest]) (*connect.Response[symbolonv1.GetAgentDecisionResponse], error) {
	s, err := a.f.machineSession(ctx)
	if err != nil {
		return nil, err
	}
	a.f.mu.Lock()
	defer a.f.mu.Unlock()
	r, ok := a.f.agentReqs[id(req.Msg.GetRequestId())]
	if !ok || r.machine != s.authority {
		return nil, connect.NewError(connect.CodeNotFound, nil)
	}
	return connect.NewResponse(&symbolonv1.GetAgentDecisionResponse{Ready: r.decision != nil, Envelope: r.decision}), nil
}

func (a fakeAgents) ListAgentRequests(ctx context.Context, _ *connect.Request[symbolonv1.ListAgentRequestsRequest]) (*connect.Response[symbolonv1.ListAgentRequestsResponse], error) {
	s, err := a.f.deviceSession(ctx)
	if err != nil {
		return nil, err
	}
	a.f.mu.Lock()
	defer a.f.mu.Unlock()
	res := &symbolonv1.ListAgentRequestsResponse{}
	for rid, r := range a.f.agentReqs {
		if r.account == s.account && r.decision == nil {
			res.Requests = append(res.Requests, &symbolonv1.AgentRequest{RequestId: append([]byte{}, rid[:]...),
				MachineId: append([]byte{}, r.machine[:]...), Envelope: r.envelope, CreatedAt: timestamppb.Now()})
		}
	}
	return connect.NewResponse(res), nil
}

func (a fakeAgents) PutAgentDecision(ctx context.Context, req *connect.Request[symbolonv1.PutAgentDecisionRequest]) (*connect.Response[symbolonv1.PutAgentDecisionResponse], error) {
	s, err := a.f.deviceSession(ctx)
	if err != nil {
		return nil, err
	}
	a.f.mu.Lock()
	defer a.f.mu.Unlock()
	r, ok := a.f.agentReqs[id(req.Msg.GetRequestId())]
	if !ok || r.account != s.account || r.decision != nil {
		return nil, connect.NewError(connect.CodeNotFound, nil)
	}
	r.decision = req.Msg.GetEnvelope()
	return connect.NewResponse(&symbolonv1.PutAgentDecisionResponse{}), nil
}
