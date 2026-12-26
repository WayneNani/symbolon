package client_test

import (
	"bytes"
	"testing"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// TestAgent: the AgentService calls of both sides against the fake (spec/23 §3.1), and malformed answers.
func TestAgent(t *testing.T) {
	f := newFake(t)
	c := f.client()
	a := create(t, f, c, "alice")
	machine, keys := logs.NewID(), crypto.GenerateAuthorityKeys()
	ok(t, a.s.RegisterMachine(ctx, machine, keys.Bundle()))
	m, err := c.SignInMachine(ctx, a.id, machine, keys)
	ok(t, err)

	r := logs.NewID()
	ok(t, m.CreateAgentRequest(ctx, r, []byte("E"), nil))
	ready, _, err := m.GetAgentDecision(ctx, r)
	ok(t, err)
	if ready {
		t.Fatal("ready before a decision")
	}
	list, err := a.s.ListAgentRequests(ctx)
	ok(t, err)
	if len(list) != 1 || list[0].ID != r || list[0].Machine != machine || !bytes.Equal(list[0].Envelope, []byte("E")) ||
		list[0].Created == 0 {
		t.Fatalf("listed %+v", list)
	}
	b, err := a.s.AgentBundle(ctx, machine)
	ok(t, err)
	if b.Kid() != keys.Kid() {
		t.Fatal("bundle")
	}
	_, err = a.s.AgentBundle(ctx, logs.NewID())
	is(t, "unknown machine", err, sync.ErrNotFound)
	ok(t, a.s.PutAgentDecision(ctx, r, []byte("D")))
	is(t, "decided twice", a.s.PutAgentDecision(ctx, r, []byte("D")), sync.ErrNotFound)
	ready, dec, err := m.GetAgentDecision(ctx, r)
	ok(t, err)
	if !ready || !bytes.Equal(dec, []byte("D")) {
		t.Fatal("decision")
	}
	_, _, err = m.GetAgentDecision(ctx, logs.NewID())
	is(t, "unknown request", err, sync.ErrNotFound)
	is(t, "a device stores", a.s.PutAgentDecision(ctx, logs.NewID(), []byte("D")), sync.ErrNotFound)

	// A revoked machine's bundle is not used.
	ok(t, a.s.RevokeMachine(ctx, machine))
	_, err = a.s.AgentBundle(ctx, machine)
	is(t, "revoked", err, sync.ErrNotFound)

	// Malformed listings.
	good := func() *symbolonv1.AgentRequest {
		return &symbolonv1.AgentRequest{RequestId: make([]byte, 16), MachineId: make([]byte, 16)}
	}
	long := make([]*symbolonv1.AgentRequest, 33)
	for i := range long {
		long[i] = good()
	}
	shortID, shortMachine := good(), good()
	shortID.RequestId, shortMachine.MachineId = []byte{1}, []byte{1}
	for name, l := range map[string][]*symbolonv1.AgentRequest{"too many": long, "request id": {shortID},
		"machine id": {shortMachine}} {
		f.hook("/symbolon.v1.AgentService/ListAgentRequests", func(connect.AnyRequest) (connect.AnyResponse, error) {
			return connect.NewResponse(&symbolonv1.ListAgentRequestsResponse{Requests: l}), nil
		})
		_, err := a.s.ListAgentRequests(ctx)
		is(t, name, err, client.ErrProtocol)
	}
	f.hook("/symbolon.v1.MachineService/ListMachines", func(connect.AnyRequest) (connect.AnyResponse, error) {
		return nil, connect.NewError(connect.CodeUnavailable, nil)
	})
	_, err = a.s.AgentBundle(ctx, machine)
	is(t, "machines unavailable", err, client.ErrUnavailable)
	f.hook("/symbolon.v1.AgentService/ListAgentRequests", func(connect.AnyRequest) (connect.AnyResponse, error) {
		return nil, connect.NewError(connect.CodeUnavailable, nil)
	})
	_, err = a.s.ListAgentRequests(ctx)
	is(t, "list unavailable", err, client.ErrUnavailable)
}
