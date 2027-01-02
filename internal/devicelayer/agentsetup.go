package devicelayer

import (
	"context"
	"errors"
	"fmt"

	"github.com/WayneNani/symbolon/core/agent"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
)

// Registering an AI agent (23 AG-1): its machine waits in 'symbolon machine init', the user compares its fingerprint, and a
// record in a vault says which secrets it may ask for.

// MachineDesk is the server's side of a new machine (05 §10, MA-7).
type MachineDesk interface {
	Machines
	// OpenMachineWindow lets machines ask this account for 10 minutes.
	OpenMachineWindow(ctx context.Context) error
	// ListMachineRequests returns the open machine requests of the account (05 §10 step 2).
	ListMachineRequests(ctx context.Context) ([]client.MachineRequest, error)
	// RegisterMachine registers a machine bundle after the fingerprint comparison (MA-1).
	RegisterMachine(ctx context.Context, machine logs.ID, bundle *crypto.Bundle) error
	// CompleteMachineRequest answers a machine request (a hint for the machine, MA-2).
	CompleteMachineRequest(ctx context.Context, machine logs.ID, response []byte) error
	// GrantMachine gives a machine server-side read access to a vault (MA-5). The grant in the vault log is what the machine
	// checks; this is only the server's access control.
	GrantMachine(ctx context.Context, vault, machine logs.ID) error
}

// ErrSecretAuthor: another account wrote what the item holds, and the own one did not check it, so every request for it would be
// refused (AG-9).
var ErrSecretAuthor = errors.New("devicelayer: another account wrote this item, and it was not checked since")

// ErrSecretShort: symbolon-proxy cannot protect a value shorter than agent.MinProxyValue (23 PX-12).
var ErrSecretShort = errors.New("devicelayer: the value is too short for symbolon-proxy")

// ErrItemChanged: another device changed the item since the user saw it. Nothing was saved.
var ErrItemChanged = errors.New("nothing was saved: another device changed this entry meanwhile")

// MachineInit is the command that makes a machine ask the account at server; handle may be empty.
func (s *Session) MachineInit(server, handle, name string) string {
	if handle == "" {
		handle = s.D.Log().Account().String()
	}
	return fmt.Sprintf("symbolon machine init --server %s --account %s --trust %s --name %s", server, handle,
		crypto.Fingerprint(s.D.Log().GenesisKid()), name)
}

// WaitingMachines returns the open machine requests. One that names another machine than the one it is filed under is left out.
func WaitingMachines(ctx context.Context, m MachineDesk) ([]*machine.Request, error) {
	listed, err := m.ListMachineRequests(ctx)
	if err != nil {
		return nil, err
	}
	var out []*machine.Request
	for _, l := range listed {
		if r, err := machine.DecodeRequest(string(l.Request)); err == nil && r.Machine == l.Machine {
			out = append(out, r)
		}
	}
	return out, nil
}

// Compared reports whether this device compared the machine before; crypto.ErrKeyChanged when it had another key then.
func (s *Session) Compared(id logs.ID, bundle *crypto.Bundle) (bool, error) {
	pin, ok := s.Eng.MachinePin(id)
	if ok && pin.Kid != bundle.Kid() {
		return false, fmt.Errorf("%w: machine %s presents another key than the one compared before", crypto.ErrKeyChanged,
			id.String()[:8])
	}
	return ok, nil
}

// AgentOf returns the live record of a machine in the vaults, false without one. With two of them every request of the machine
// is refused (AG-6 d).
func (s *Session) AgentOf(vaults []logs.ID, machine logs.ID) (agent.Found, bool, error) {
	cands, err := s.Eng.AgentCandidates(vaults)
	if err != nil {
		return agent.Found{}, false, err
	}
	f, err := agent.FindRecord(cands, s.D.Log().Account(), machine)
	if errors.Is(err, agent.ErrNoRecord) {
		return agent.Found{}, false, nil
	}
	return f, err == nil, err
}

// CheckAgentSecret refuses a secret of an item in vault that no request would get (AG-9). It reports whether the value is too
// short for symbolon-proxy, which only a secret in plain mode may be.
func (s *Session) CheckAgentSecret(vault logs.ID, sec items.AgentSecret) (short bool, err error) {
	rev, err := s.Eng.Open(vault, logs.ID(sec.Item))
	if err != nil {
		return false, err
	}
	if !rev.CheckedBy(items.ID(s.D.Log().Account())) {
		return false, ErrSecretAuthor
	}
	p, _ := rev.Plain() // nil outside the schema: agent.ErrSecretItem
	if sec.TOTP {
		_, err := agent.TOTPOf(p)
		return false, err
	}
	v, err := agent.Value(p, sec.Field)
	if err != nil {
		return false, err
	}
	short = len(v) < agent.MinProxyValue
	if short && !sec.Plain {
		return true, ErrSecretShort
	}
	return short, nil
}

// AgentBuild builds the record of an agent for a new item, or for the item whose revision seen the user saw: it keeps its other
// content (notes, tags).
func AgentBuild(name string, rec *items.AgentRecord, seen items.Triple) Build {
	return func(_ *items.RevisionKey, cur *items.Revision) (*items.Plain, error) {
		if cur == nil {
			return &items.Plain{Type: items.TypeAgent, Title: name, Agent: rec}, nil
		}
		if cur.Triple() != seen {
			return nil, ErrItemChanged
		}
		p, err := cur.Plain()
		if err != nil {
			return nil, err
		}
		q := *p
		q.Title, q.Agent = name, rec
		return &q, nil
	}
}

// agentAnswer is the answer to the machine request of a registered agent: a hint that it is an agent (no vault).
type agentAnswer struct {
	Agent bool `cbor:"agent"`
}

// RegisterAgent registers the machine that the user compared, pins it, writes its record with write and, if it waits, lets it
// go on.
func (s *Session) RegisterAgent(ctx context.Context, m MachineDesk, r *machine.Request, waits bool, write func() error) error {
	if err := m.RegisterMachine(ctx, r.Machine, r.Bundle); err != nil {
		return err
	}
	if err := s.Eng.PinMachine(r.Machine, r.Bundle.Kid()); err != nil {
		return err
	}
	if err := write(); err != nil || !waits {
		return err
	}
	answer, _ := cbor.Marshal(agentAnswer{Agent: true}) // fixed types always encode
	return m.CompleteMachineRequest(ctx, r.Machine, answer)
}
