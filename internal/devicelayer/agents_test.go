package devicelayer

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/agent"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

// machineList is the server's list of the account's machines.
type machineList struct {
	list      []client.RegisteredMachine
	listErr   error
	revokeErr error
	revoked   []logs.ID
}

func (m *machineList) ListMachines(context.Context) ([]client.RegisteredMachine, error) {
	return m.list, m.listErr
}

func (m *machineList) RevokeMachine(_ context.Context, id logs.ID) error {
	m.revoked = append(m.revoked, id)
	return m.revokeErr
}

func agentRecord(title string, machine byte, trashed uint64) *items.Plain {
	return &items.Plain{Type: items.TypeAgent, Title: title, Trashed: trashed, Agent: &items.AgentRecord{
		ID: items.ID{machine}, Kid: make([]byte, 32),
		Secrets: []items.AgentSecret{{Handle: "h", Item: items.ID{1}, Hosts: []string{"a.example.org"}}}}}
}

func TestAgents(t *testing.T) { // spec/23 AG-5
	w := newWorld(t)
	s := w.session()
	mine := func(v logs.ID, p *items.Plain) { w.putPlain(w.eng, w.d, v, p) }
	mine(w.personal(), agentRecord("zeta", 1, 0))
	mine(w.personal(), agentRecord("zeta, old record", 1, 5)) // a live one is there
	mine(w.secrets, agentRecord("alpha", 2, 0))
	mine(w.personal(), agentRecord("gone", 3, 0))
	mine(w.personal(), agentRecord("ended", 2, 5))
	mine(w.personal(), agentRecord("hidden", 5, 5)) // in the trash, and the server still accepts it
	w.put(w.personal(), "no agent")
	_, err := w.bobEng.LoadVaultKeys(w.ctx, w.bobD, w.shared)
	must(t, err)
	_, err = w.bobEng.SyncVault(w.ctx, w.shared)
	must(t, err)
	bobs := func(p *items.Plain) { w.putPlain(w.bobEng, w.bobD, w.shared, p) }
	bobs(agentRecord("of bob", 9, 0))
	bobs(agentRecord("saved by bob", 4, 0))
	bobs(agentRecord("forged by bob", 1, 0))
	bobs(agentRecord("trashed by bob", 6, 5))
	_, err = w.eng.SyncVault(w.ctx, w.shared)
	must(t, err)

	m := &machineList{list: []client.RegisteredMachine{{Machine: logs.ID{1}}, {Machine: logs.ID{2}, Revoked: true},
		{Machine: logs.ID{4}}, {Machine: logs.ID{5}}, {Machine: logs.ID{6}}}}
	vaults := []logs.ID{w.personal(), w.secrets, w.shared}
	got, err := s.Agents(w.ctx, m, vaults)
	must(t, err)
	type row struct {
		name  string
		vault logs.ID
		state string
	}
	rows := make([]row, 0, len(got))
	for _, a := range got {
		rows = append(rows, row{a.Name, a.Vault, a.State(1)})
		if a.Record == nil || a.Plain.Agent != a.Record || a.Item == (logs.ID{}) {
			t.Fatalf("agent %+v", a)
		}
	}
	if want := []row{{"alpha", w.secrets, AgentRevoked}, {"gone", w.personal(), AgentRevoked},
		{"hidden", w.personal(), AgentActive}, {"saved by bob", w.shared, AgentActive},
		{"trashed by bob", w.shared, AgentActive}, {"zeta", w.personal(), AgentActive}}; !slices.Equal(rows, want) {
		t.Fatalf("agents %v, want %v", rows, want)
	}
	end := agentRecord("x", 1, 0)
	end.Agent.Expires = 5
	if got := (Agent{Found: agent.Found{Record: end.Agent}, Accepted: true}).State(6); got != AgentExpired {
		t.Fatalf("after the end of the record: %s", got)
	}

	if got, err := s.Agents(w.ctx, m, []logs.ID{logs.NewID()}); err != nil || len(got) != 0 {
		t.Fatalf("a vault without items: %v %v", got, err)
	}
	m.listErr = errInjected
	if _, err := s.Agents(w.ctx, m, vaults); !errors.Is(err, errInjected) {
		t.Fatalf("the server's list failed: %v", err)
	}
	m.listErr = nil
	w.reopen() // without the keyring no item can be read
	if n := len(w.eng.VaultState(w.secrets).Triples()); n == 0 {
		t.Fatal("no items")
	}
	if got, err := w.session().Agents(w.ctx, m, vaults); err != nil || len(got) != 0 {
		t.Fatalf("items that cannot be read: %v %v", got, err)
	}
}

func TestRevokeAgent(t *testing.T) { // spec/23 AG-5
	w := newWorld(t)
	s := w.session()
	m := &machineList{list: []client.RegisteredMachine{{Machine: logs.ID{1}}, {Machine: logs.ID{2}, Revoked: true}}}
	var trashed int
	trash := func(err error) func() error {
		return func() error {
			trashed++
			return err
		}
	}
	// The machine first: while the server does not revoke it, the record stays.
	m.revokeErr = errInjected
	if err := s.RevokeAgent(w.ctx, m, agentRecord("a", 1, 0), trash(nil)); !errors.Is(err, errInjected) || trashed != 0 {
		t.Fatalf("not revoked: %v, trashed %d", err, trashed)
	}
	if err := s.RevokeAgent(w.ctx, m, agentRecord("a", 1, 5), trash(nil)); !errors.Is(err, errInjected) || trashed != 0 {
		t.Fatalf("in the trash and not revoked: %v, trashed %d", err, trashed)
	}
	m.revoked, m.revokeErr = nil, nil
	must(t, s.RevokeAgent(w.ctx, m, agentRecord("a", 1, 0), trash(nil)))
	must(t, s.RevokeAgent(w.ctx, m, agentRecord("in the trash", 1, 5), trash(errInjected)))
	must(t, s.RevokeAgent(w.ctx, m, agentRecord("revoked before", 2, 0), trash(nil)))
	if len(w.notices) != 0 || trashed != 2 || !slices.Equal(m.revoked, []logs.ID{{1}, {1}}) {
		t.Fatalf("revoked %v, trashed %d, notices %v", m.revoked, trashed, w.notices)
	}
	must(t, s.RevokeAgent(w.ctx, m, agentRecord("a", 1, 0), trash(errInjected)))
	if !w.noted("record is not in the trash") {
		t.Fatalf("notices %v", w.notices)
	}
	if err := s.RevokeAgent(w.ctx, m, agentRecord("revoked before", 2, 0), trash(errInjected)); !errors.Is(err, errInjected) {
		t.Fatalf("the record stays: %v", err)
	}
}

// TestEndAgent (23 AG-5): only a live record that this account wrote last ends its machine; for anything else the server is asked
// nothing.
func TestEndAgent(t *testing.T) {
	w := newWorld(t)
	s, pv := w.session(), w.personal()
	m := &machineList{list: []client.RegisteredMachine{{Machine: logs.ID{1}}, {Machine: logs.ID{2}, Revoked: true}}, listErr: errInjected}
	end := func(vault logs.ID, tr items.Triple) error { return s.EndAgent(w.ctx, m, vault, logs.ID(tr.Item)) }
	_, err := w.bobEng.LoadVaultKeys(w.ctx, w.bobD, w.shared)
	must(t, err)
	_, err = w.bobEng.SyncVault(w.ctx, w.shared)
	must(t, err)
	w.putPlain(w.bobEng, w.bobD, w.shared, agentRecord("by bob", 1, 0))
	_, err = w.eng.SyncVault(w.ctx, w.shared)
	must(t, err)
	for _, tr := range w.eng.VaultState(w.shared).Triples() {
		must(t, end(w.shared, tr))
	}
	for _, p := range []*items.Plain{{Type: items.TypeNote, Title: "note"}, agentRecord("in the trash", 1, 5)} {
		must(t, end(pv, w.bin(pv, p)[0]))
	}
	must(t, s.EndAgent(w.ctx, m, pv, logs.NewID()))
	if isAgent(nil) {
		t.Fatal("an item outside the schema is a record")
	}

	mine := w.bin(pv, agentRecord("mine", 1, 0))[0]
	if err := end(pv, mine); !errors.Is(err, errInjected) {
		t.Fatalf("the server's list failed: %v", err)
	}
	m.listErr = nil
	must(t, end(pv, w.bin(pv, agentRecord("revoked", 2, 0))[0]))
	must(t, end(pv, w.bin(pv, agentRecord("of another account", 3, 0))[0]))
	if len(m.revoked) != 0 {
		t.Fatalf("revoked %v", m.revoked)
	}
	must(t, end(pv, mine))
	if !slices.Equal(m.revoked, []logs.ID{{1}}) {
		t.Fatalf("revoked %v", m.revoked)
	}
	m.revokeErr = errInjected
	if err := end(pv, mine); !errors.Is(err, errInjected) {
		t.Fatalf("not revoked: %v", err)
	}
}
