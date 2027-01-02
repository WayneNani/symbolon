package devicelayer

import (
	"cmp"
	"context"
	"errors"
	"slices"

	"github.com/WayneNani/symbolon/core/agent"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

// Machines lists and revokes the account's machines at the server (05 §10); the agents of 23 are machines.
type Machines interface {
	ListMachines(ctx context.Context) ([]client.RegisteredMachine, error)
	RevokeMachine(ctx context.Context, machine logs.ID) error
}

// States of an Agent.
const (
	AgentActive  = "active"
	AgentExpired = "expired" // the record's end has passed
	AgentRevoked = "revoked" // the server refuses the machine
)

// Agent is an agent of the account: its record and whether the server still accepts its machine.
type Agent struct {
	agent.Found
	Plain    *items.Plain
	Accepted bool
}

// State returns the agent's state at now.
func (a Agent) State(now uint64) string {
	if !a.Accepted {
		return AgentRevoked
	}
	if a.Record.Expired(now) {
		return AgentExpired
	}
	return AgentActive
}

// Agents returns the account's agents in the vaults, by name. The other members of a shared vault write there as well, so
// a record counts by who wrote it (AG-6): live ones of this account; else, for a machine of the account, live ones of
// others; else, while the server accepts the machine, those in the trash, from where an agent would work on unseen.
func (s *Session) Agents(ctx context.Context, m Machines, vaults []logs.ID) ([]Agent, error) {
	accepted, err := AcceptedMachines(ctx, m)
	if err != nil {
		return nil, err
	}
	const trashed, foreign, own = 1, 2, 3
	best := map[items.ID]int{}
	var found []Agent
	var ranks []int
	for _, c := range s.agentRecords(vaults) {
		ok, mine := accepted[logs.ID(c.Plain.Agent.ID)]
		rank := 0
		switch {
		case c.Plain.InTrash():
			if ok {
				rank = trashed
			}
		case c.Author == s.D.Log().Account():
			rank = own
		case mine:
			rank = foreign
		}
		best[c.Plain.Agent.ID] = max(best[c.Plain.Agent.ID], rank)
		ranks = append(ranks, rank)
		found = append(found, Agent{Accepted: ok, Plain: c.Plain, Found: agent.Found{Vault: c.Vault, Item: c.Item,
			Name: c.Plain.Title, Record: c.Plain.Agent}})
	}
	var out []Agent
	for i, a := range found {
		if ranks[i] > 0 && ranks[i] == best[a.Record.ID] {
			out = append(out, a)
		}
	}
	slices.SortStableFunc(out, func(a, b Agent) int { return cmp.Compare(a.Name, b.Name) })
	return out, nil
}

// agentRecords returns the agent records in the vaults, also those in the trash. An item that cannot be read is no record.
func (s *Session) agentRecords(vaults []logs.ID) []agent.Candidate {
	var out []agent.Candidate
	for _, v := range vaults {
		for _, t := range s.Eng.VaultState(v).Triples() {
			rev, err := s.Eng.Open(v, logs.ID(t.Item))
			if err != nil {
				continue
			}
			if p, _ := rev.Plain(); isAgent(p) {
				out = append(out, agent.Candidate{Vault: v, Item: logs.ID(t.Item), Plain: p,
					Author: logs.ID(rev.Header.Author.Account)})
			}
		}
	}
	return out
}

// RevokeAgent ends the agent of record p for a user who asks for it (23 AG-5) and moves a live record to the trash. Once
// the server refuses the agent, a record that cannot be moved (a vault this device cannot write to) is only a notice.
func (s *Session) RevokeAgent(ctx context.Context, m Machines, p *items.Plain, trash func() error) error {
	ended, err := endMachine(ctx, m, p)
	if err != nil || p.InTrash() {
		return err
	}
	err = trash()
	if ended && err != nil {
		s.Notice("the agent is revoked, but its record is not in the trash: " + s.Describe(err))
		return nil
	}
	return err
}

// EndAgent revokes the machine of a live agent record at the server before the record goes to the trash or is deleted (23 AG-5);
// every other item is left alone. The machine comes first: only its end reaches an approval that is still open (PX-21), and while
// the record is live the user can repeat what broke off.
//
// In a shared vault others write as well, and a record can name any machine. So the accepted revision itself decides, not what the
// caller holds: a record that another account wrote last ends nothing, nor does one in the trash, whose revision says who moved it
// there and not whose record it was. RevokeAgent ends the machine of any record.
func (s *Session) EndAgent(ctx context.Context, m Machines, vault, item logs.ID) error {
	rev, _ := s.Eng.Open(vault, item)
	if rev == nil {
		return nil // what this device cannot read is no record
	}
	p, _ := rev.Plain()
	if !isAgent(p) {
		return nil
	}
	if p.InTrash() || logs.ID(rev.Header.Author.Account) != s.D.Log().Account() {
		return nil
	}
	_, err := endMachine(ctx, m, p)
	return err
}

// ErrAgentRestore: a restore would write an agent record.
var ErrAgentRestore = errors.New("an AI agent cannot be restored: set it up again")

// Restore makes p, which a restore is about to write, live: out of the trash (04 TR-2) or from an older version (HI-8). It refuses
// an agent record, because the server does not take its machine back (23 AG-5).
func Restore(p *items.Plain) error {
	if isAgent(p) {
		return ErrAgentRestore
	}
	p.Trashed = 0
	return nil
}

// endMachine revokes the machine of an agent record; it reports whether the server accepted it until then.
func endMachine(ctx context.Context, m Machines, p *items.Plain) (bool, error) {
	id := logs.ID(p.Agent.ID)
	accepted, err := AcceptedMachines(ctx, m)
	if !accepted[id] { // no list at all: err
		return false, err
	}
	return true, m.RevokeMachine(ctx, id)
}

// isAgent reports whether p is an agent record; nil is an item outside the schema.
func isAgent(p *items.Plain) bool { return p != nil && p.Type == items.TypeAgent }

// AcceptedMachines returns the account's machines, true for those that are not revoked.
func AcceptedMachines(ctx context.Context, m Machines) (map[logs.ID]bool, error) {
	list, err := m.ListMachines(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[logs.ID]bool, len(list))
	for _, r := range list {
		out[r.Machine] = !r.Revoked
	}
	return out, nil
}
