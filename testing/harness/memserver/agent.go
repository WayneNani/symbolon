package memserver

import (
	"bytes"
	"context"
	"slices"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Agent requests (spec/23 §3.1) as server/ enforces them: a registered machine stores an opaque
// request for at most 10 minutes (at most 4 open per machine, 32 per account); the owner account lists the open,
// undecided ones and stores one decision per request; the requesting machine fetches it. The server verifies
// nothing. A machine's bundle is what RegisterAgent recorded (server/: RegisterMachine).

// Agent-request limits of server/.
const (
	AgentLifetime        = 600
	MaxAgentPerMachine   = 4
	MaxAgentPerAccount   = 32
	MaxAgentEnvelope     = 16 << 10
	MaxAgentDecisionSize = 128 << 10
)

type agentReq struct {
	listing  sync.AgentListing
	account  logs.ID
	hint     []byte
	expires  uint64
	decision []byte
}

var _ sync.AgentTransport = (*Session)(nil)

// RegisterAgent records a machine of an owner account with its bundle (server/: RegisterMachine), so that its
// session may store agent requests and the owner's devices get its bundle.
func (s *Server) RegisterAgent(machine, owner logs.ID, b *crypto.Bundle) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.owners[machine] = owner
	s.agentBundles[machine] = b
}

// RevokeAgent revokes a machine at the server: its sessions cannot ask any more, its bundle is no longer listed and
// its requests go.
func (s *Server) RevokeAgent(machine logs.ID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.owners, machine)
	delete(s.agentBundles, machine)
	s.agentReqs = slices.DeleteFunc(s.agentReqs, func(r *agentReq) bool { return r.listing.Machine == machine })
}

// Machines returns the machines of the calling account; a revoked one is gone (server/ marks it).
func (c *Session) Machines() map[logs.ID]*crypto.Bundle {
	defer c.lock()()
	out := map[logs.ID]*crypto.Bundle{}
	for id, owner := range c.s.owners {
		if owner == c.account {
			out[id] = c.s.agentBundles[id]
		}
	}
	return out
}

// RevokeMachine revokes a machine of the calling account.
func (c *Session) RevokeMachine(_ context.Context, machine logs.ID) error {
	unlock := c.lock()
	own := c.s.owners[machine] == c.account
	unlock()
	if !own {
		return sync.ErrNotFound
	}
	c.s.RevokeAgent(machine)
	return nil
}

// liveAgentRequests drops expired requests and returns the rest.
func (s *Server) liveAgentRequests() []*agentReq {
	now := s.now()
	s.agentReqs = slices.DeleteFunc(s.agentReqs, func(r *agentReq) bool { return r.expires <= now })
	return s.agentReqs
}

// CreateAgentRequest stores an open request of the calling machine (a session of a registered machine id).
func (c *Session) CreateAgentRequest(_ context.Context, id logs.ID, env, hint []byte) error {
	defer c.lock()()
	owner, ok := c.s.owners[c.account]
	if !ok {
		return sync.ErrForbidden
	}
	if len(env) > MaxAgentEnvelope {
		return sync.ErrTooLarge
	}
	live := c.s.liveAgentRequests()
	mine, theirs := 0, 0
	for _, r := range live {
		if r.listing.ID == id {
			return sync.ErrConflict
		}
		if r.listing.Machine == c.account {
			mine++
		}
		if r.account == owner {
			theirs++
		}
	}
	if mine >= MaxAgentPerMachine || theirs >= MaxAgentPerAccount {
		return sync.ErrRateLimited
	}
	now := c.s.now()
	c.s.agentReqs = append(c.s.agentReqs, &agentReq{listing: sync.AgentListing{ID: id, Machine: c.account,
		Envelope: bytes.Clone(env), Created: now}, account: owner, hint: bytes.Clone(hint), expires: now + AgentLifetime})
	c.s.write()
	return nil
}

// AgentSlot returns the slot of a ping to the account's devices (server/: app.claim_push): the machine id and the
// hint of the newest open request, nil without one or without its hint.
func (s *Server) AgentSlot(account logs.ID) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range slices.Backward(s.liveAgentRequests()) {
		if r.account != account || r.decision != nil {
			continue
		}
		if r.hint == nil {
			return nil
		}
		return append(bytes.Clone(r.listing.Machine[:]), r.hint...)
	}
	return nil
}

// GetAgentDecision returns the decision of one of the calling machine's unexpired requests.
func (c *Session) GetAgentDecision(_ context.Context, id logs.ID) (bool, []byte, error) {
	defer c.lock()()
	for _, r := range c.s.liveAgentRequests() {
		if r.listing.ID == id && r.listing.Machine == c.account {
			return r.decision != nil, bytes.Clone(r.decision), nil
		}
	}
	return false, nil, sync.ErrNotFound
}

// ListAgentRequests implements sync.AgentTransport.
func (c *Session) ListAgentRequests(context.Context) ([]sync.AgentListing, error) {
	defer c.lock()()
	var out []sync.AgentListing
	for _, r := range c.s.liveAgentRequests() {
		if r.account == c.account && r.decision == nil {
			l := r.listing
			l.Envelope = bytes.Clone(l.Envelope)
			out = append(out, l)
		}
	}
	return out, nil
}

// PutAgentDecision implements sync.AgentTransport.
func (c *Session) PutAgentDecision(_ context.Context, id logs.ID, env []byte) error {
	defer c.lock()()
	if len(env) > MaxAgentDecisionSize {
		return sync.ErrTooLarge
	}
	for _, r := range c.s.liveAgentRequests() {
		if r.listing.ID == id && r.account == c.account && r.decision == nil {
			r.decision = bytes.Clone(env)
			c.s.write()
			return nil
		}
	}
	return sync.ErrNotFound
}

// AgentBundle implements sync.AgentTransport.
func (c *Session) AgentBundle(_ context.Context, m logs.ID) (*crypto.Bundle, error) {
	defer c.lock()()
	b, ok := c.s.agentBundles[m]
	if !ok || c.s.owners[m] != c.account {
		return nil, sync.ErrNotFound
	}
	return b, nil
}

// cloneAgents copies the agent state for Clone.
func (s *Server) cloneAgents(c *Server) {
	for _, r := range s.agentReqs {
		cp := *r
		c.agentReqs = append(c.agentReqs, &cp)
	}
	for m, b := range s.agentBundles {
		c.agentBundles[m] = b
	}
}
