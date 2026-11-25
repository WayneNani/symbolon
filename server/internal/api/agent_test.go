package api_test

import (
	"context"
	"errors"
	"testing"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
)

// agentCalls are the matrix rows of AgentService (spec/23 §3.1). machine is the machine persona; every call that
// needs an open request first clears the table (the per-machine limit) and lets the machine store a fresh one.
func agentCalls(e *env, machine *client) map[string]call {
	open := func(ctx context.Context) []byte {
		if _, err := e.db.Admin.Exec(ctx, "delete from app.agent_requests"); err != nil {
			e.t.Fatal(err)
		}
		id := randBytes(16)
		must(machine.agents.CreateAgentRequest(ctx, req(&symbolonv1.CreateAgentRequestRequest{RequestId: id,
			Envelope: []byte("env")})))
		return id
	}
	return map[string]call{
		"CreateAgentRequest of a machine": {"symbolon.v1.AgentService.CreateAgentRequest", func(ctx context.Context, p *client) error {
			if _, err := e.db.Admin.Exec(ctx, "delete from app.agent_requests"); err != nil {
				e.t.Fatal(err)
			}
			_, err := p.agents.CreateAgentRequest(ctx, req(&symbolonv1.CreateAgentRequestRequest{RequestId: randBytes(16),
				Envelope: []byte("env")}))
			return err
		}},
		"GetAgentDecision of the machine's request": {"symbolon.v1.AgentService.GetAgentDecision", func(ctx context.Context, p *client) error {
			_, err := p.agents.GetAgentDecision(ctx, req(&symbolonv1.GetAgentDecisionRequest{RequestId: open(ctx)}))
			return err
		}},
		"ListAgentRequests": {"symbolon.v1.AgentService.ListAgentRequests", func(ctx context.Context, p *client) error {
			_, err := p.agents.ListAgentRequests(ctx, req(&symbolonv1.ListAgentRequestsRequest{}))
			return err
		}},
		"PutAgentDecision of a request of the owner's machine": {"symbolon.v1.AgentService.PutAgentDecision", func(ctx context.Context, p *client) error {
			_, err := p.agents.PutAgentDecision(ctx, req(&symbolonv1.PutAgentDecisionRequest{RequestId: open(ctx),
				Envelope: []byte("dec")}))
			return err
		}},
	}
}

// TestAgentRelay runs one request through the server: the machine stores it, the owner lists and decides it, the
// machine fetches the decision; a second decision, a foreign machine and a taken id are refused (spec/23 §3.1).
func TestAgentRelay(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	owner := e.signUp("owner")
	mid, keys := owner.registerMachine()
	m := must(owner.machineSignIn(mid, keys))
	oid, okeys := owner.registerMachine()
	other := must(owner.machineSignIn(oid, okeys))

	id := randBytes(16)
	res := must(m.agents.CreateAgentRequest(ctx, req(&symbolonv1.CreateAgentRequestRequest{RequestId: id, Envelope: []byte("E")})))
	if !res.Msg.GetExpiresAt().IsValid() {
		t.Fatal("no expiry")
	}
	_, err := m.agents.CreateAgentRequest(ctx, req(&symbolonv1.CreateAgentRequestRequest{RequestId: id, Envelope: []byte("E")}))
	wantCode(t, "taken id", err, connect.CodeAlreadyExists)
	_, err = m.agents.CreateAgentRequest(ctx, req(&symbolonv1.CreateAgentRequestRequest{RequestId: randBytes(3), Envelope: []byte("E")}))
	wantCode(t, "short id", err, connect.CodeInvalidArgument)

	list := must(owner.agents.ListAgentRequests(ctx, req(&symbolonv1.ListAgentRequestsRequest{})))
	if n := len(list.Msg.GetRequests()); n != 1 || string(list.Msg.GetRequests()[0].GetMachineId()) != string(mid[:]) ||
		string(list.Msg.GetRequests()[0].GetEnvelope()) != "E" || !list.Msg.GetRequests()[0].GetCreatedAt().IsValid() {
		t.Fatalf("list: %v", list.Msg)
	}
	got := must(m.agents.GetAgentDecision(ctx, req(&symbolonv1.GetAgentDecisionRequest{RequestId: id})))
	if got.Msg.GetReady() {
		t.Fatal("ready before a decision")
	}
	_, err = other.agents.GetAgentDecision(ctx, req(&symbolonv1.GetAgentDecisionRequest{RequestId: id}))
	wantCode(t, "another machine", err, connect.CodeNotFound)
	must(owner.agents.PutAgentDecision(ctx, req(&symbolonv1.PutAgentDecisionRequest{RequestId: id, Envelope: []byte("D")})))
	_, err = owner.agents.PutAgentDecision(ctx, req(&symbolonv1.PutAgentDecisionRequest{RequestId: id, Envelope: []byte("D2")}))
	wantCode(t, "second decision", err, connect.CodeNotFound)
	got = must(m.agents.GetAgentDecision(ctx, req(&symbolonv1.GetAgentDecisionRequest{RequestId: id})))
	if !got.Msg.GetReady() || string(got.Msg.GetEnvelope()) != "D" {
		t.Fatalf("decision: %v", got.Msg)
	}
	for range 3 {
		must(m.agents.CreateAgentRequest(ctx, req(&symbolonv1.CreateAgentRequestRequest{RequestId: randBytes(16), Envelope: []byte("E")})))
	}
	_, err = m.agents.CreateAgentRequest(ctx, req(&symbolonv1.CreateAgentRequestRequest{RequestId: randBytes(16), Envelope: []byte("E")}))
	wantCode(t, "fifth open request", err, connect.CodeResourceExhausted)
}

func wantCode(t *testing.T, what string, err error, code connect.Code) {
	t.Helper()
	var ce *connect.Error
	if !errors.As(err, &ce) || ce.Code() != code {
		t.Errorf("%s: %v, want %v", what, err, code)
	}
}
