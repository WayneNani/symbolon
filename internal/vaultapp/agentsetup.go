package vaultapp

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/WayneNani/symbolon/core/agent"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// Registering an AI agent in the app and changing what it may ask for (23 AG-1, AG-2): the agent's machine waits in 'symbolon
// machine init', the user types its fingerprint, and the app writes the record.

// agentMachineName is the name in the command that the user copies.
const agentMachineName = "agent"

// WaitingMachine is a machine that asks this account; the name is its own claim.
type WaitingMachine struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// AgentChoice is something an agent may be allowed to ask for: an item, or a role of a broker (BrokerID, Role).
type AgentChoice struct {
	ItemID string `json:"itemId"`
	Title  string `json:"title"`
	// Fields are what of the item can be released, the item's main value ("") first; empty for an item with a one-time code only.
	Fields []AgentField `json:"fields"`
	// TOTP: the item can give one-time codes.
	TOTP bool `json:"totp"`
	// Foreign: another account wrote the item last. An agent gets it only after this account saved it again (AG-9).
	Foreign  bool   `json:"foreign"`
	BrokerID string `json:"brokerId"`
	// Broker tells the brokers apart: the vault and the start of the fingerprint.
	Broker string      `json:"broker"`
	Role   *BrokerRole `json:"role"`
}

// AgentField is a field of an AgentChoice.
type AgentField struct {
	// Name is the label, or the kind of a field without one; empty for the item's main value.
	Name string `json:"name"`
	// Short: too short for symbolon-proxy, so only the agent process itself can get it (PX-12).
	Short bool `json:"short"`
}

// AgentDraft is what the user enters for an agent.
type AgentDraft struct {
	// AgentID is the agent of GetAgents to change; empty registers the machine compared last (CompareAgentMachine).
	AgentID string `json:"agentId"`
	// Revision is that of the agent the user sees; CodeChanged if there is another one by now.
	Revision string `json:"revision"`
	Name     string `json:"name"`
	// VaultID is the vault of the record and of the secrets; an existing agent stays in its own.
	VaultID string `json:"vaultId"`
	// ExpiresDays ends the record after so many days: 0 never, -1 keeps the end of an existing agent.
	ExpiresDays int                `json:"expiresDays"`
	Secrets     []AgentSecretDraft `json:"secrets"`
}

// AgentSecretDraft is a secret of an AgentDraft.
type AgentSecretDraft struct {
	Handle string   `json:"handle"`
	ItemID string   `json:"itemId"`
	Field  string   `json:"field"`
	TOTP   bool     `json:"totp"`
	Hosts  []string `json:"hosts"`
	// Plain lets the agent process have the value itself (AG-15).
	Plain         bool        `json:"plain"`
	WindowSeconds int         `json:"windowSeconds"`
	Allow         []AgentRule `json:"allow"`
	// BrokerID and Role name a role of a broker instead of an item with its field or one-time code.
	BrokerID string `json:"brokerId"`
	Role     string `json:"role"`
}

// maxExpiresDays bounds the end of a record.
const maxExpiresDays = 3660

// machineCommand is what the user runs on the machine of a new agent or broker.
func (s *session) machineCommand(forBroker bool) string {
	if forBroker {
		return fmt.Sprintf(brokerCommand, s.layer().MachineInit(s.rec.Server, s.rec.Handle, "broker"))
	}
	return s.layer().MachineInit(s.rec.Server, s.rec.Handle, agentMachineName)
}

// waitingMachine returns the open request of a machine.
func (s *session) waitingMachine(ctx context.Context, id string) (*machine.Request, error) {
	list, err := devicelayer.WaitingMachines(ctx, s.conn)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(list, func(r *machine.Request) bool { return r.Machine.String() == id })
	if i < 0 {
		return nil, CodeNotFound
	}
	return list[i], nil
}

// compareMachine keeps the machine for SaveAgent or SaveBroker if the typed fingerprint is its own (MK-2).
func (s *session) compareMachine(ctx context.Context, id, fingerprint string) error {
	r, err := s.waitingMachine(ctx, id)
	if err != nil {
		return err
	}
	if err := machine.MatchFingerprint(fingerprint, r.Bundle.Kid()); err != nil {
		return err
	}
	if _, err := s.layer().Compared(r.Machine, r.Bundle); err != nil {
		return err
	}
	s.machine = r
	return nil
}

// agentChoices lists the items of a vault with a value for an agent, by title, and then what brokers issue.
func (s *session) agentChoices(ctx context.Context, vaultID string) ([]AgentChoice, error) {
	vault, _ := parseID(vaultID) // no vault has the zero id
	if !slices.Contains(s.agentVaults(), vault) {
		return nil, CodeNotFound
	}
	out := []AgentChoice{}
	for k, e := range s.entries {
		if k.vault != vault {
			continue
		}
		c := AgentChoice{ItemID: itemID(k), Title: s.titleOf(k), Fields: []AgentField{},
			Foreign: logs.ID(e.rev.Header.Author.Account) != s.d.Log().Account()}
		add := func(name string) {
			if v, err := agent.Value(e.plain, name); err == nil {
				c.Fields = append(c.Fields, AgentField{Name: name, Short: len(v) < agent.MinProxyValue})
			}
		}
		add("")
		for _, f := range e.plain.Fields {
			name := cmp.Or(f.Label, f.Kind)
			if !slices.ContainsFunc(c.Fields, func(x AgentField) bool { return x.Name == name }) {
				add(name)
			}
		}
		_, err := agent.TOTPOf(e.plain)
		c.TOTP = err == nil
		if len(c.Fields) > 0 || c.TOTP { // an agent record has neither
			out = append(out, c)
		}
	}
	slices.SortFunc(out, func(a, b AgentChoice) int {
		return cmp.Or(cmp.Compare(strings.ToLower(a.Title), strings.ToLower(b.Title)), cmp.Compare(a.ItemID, b.ItemID))
	})
	roles, err := s.brokerChoices(ctx)
	return append(out, roles...), err
}

// agentSecret builds a secret of the record from the user's input; old are the secrets of the record that it replaces. The
// schema is checked when sealing (items.ErrInvalid).
func (s *session) agentSecret(vault logs.ID, d AgentSecretDraft, old []items.AgentSecret) (items.AgentSecret, error) {
	if d.WindowSeconds <= 0 {
		return items.AgentSecret{}, CodeInvalid
	}
	out := items.AgentSecret{Handle: d.Handle, Plain: d.Plain, Window: uint64(d.WindowSeconds)}
	for _, h := range d.Hosts {
		out.Hosts = append(out.Hosts, strings.ToLower(strings.TrimSpace(h)))
	}
	slices.Sort(out.Hosts)
	out.Hosts = slices.Compact(out.Hosts)
	for _, r := range d.Allow {
		methods := slices.Sorted(slices.Values(r.Methods))
		out.Allow = append(out.Allow, items.AgentRule{Methods: slices.Compact(methods), Path: strings.TrimSpace(r.Path)})
	}
	slices.SortFunc(out.Allow, func(a, b items.AgentRule) int { return cmp.Compare(a.Path, b.Path) })
	if d.BrokerID != "" {
		broker, err := s.agentBroker(d, out, old)
		out.Broker = broker
		return out, err
	}
	k, _ := parseItemID(d.ItemID) // no vault has the zero id
	if k.vault != vault {
		return items.AgentSecret{}, CodeInvalid
	}
	out.Item, out.Field, out.TOTP = items.ID(k.item), d.Field, d.TOTP
	_, err := s.layer().CheckAgentSecret(vault, out)
	return out, err
}

// agentRecord returns the record that a draft changes and its item, or an empty one of the machine compared last. Only a record
// of this account counts (AG-6): what another member of the vault wrote is never taken over.
// It is the record of the revision that the engine holds, which the index of the session can lag behind.
func (s *session) agentRecord(d AgentDraft) (agent.Found, error) {
	if d.AgentID != "" {
		e, err := s.item(d.AgentID)
		if err != nil {
			return agent.Found{}, err
		}
		if !isAgent(e) {
			return agent.Found{}, CodeInvalid
		}
		found, _, err := s.layer().AgentOf(s.agentVaults(), logs.ID(e.plain.Agent.ID))
		if err == nil && found.Item != e.item {
			err = CodeInvalid
		}
		return found, err
	}
	vault, ok := parseID(d.VaultID)
	if !ok || s.machine == nil {
		return agent.Found{}, CodeNotFound
	}
	found, known, err := s.layer().AgentOf(s.agentVaults(), s.machine.Machine)
	if err != nil {
		return agent.Found{}, err
	}
	if known { // a registration that broke off after the record was written
		if found.Vault != vault {
			return agent.Found{}, CodeInvalid
		}
		return found, nil
	}
	kid := s.machine.Bundle.Kid()
	return agent.Found{Vault: vault, Item: logs.NewID(),
		Record: &items.AgentRecord{ID: items.ID(s.machine.Machine), Kid: kid[:]}}, nil
}

// saveAgent writes the record of a new or an existing agent.
func (s *session) saveAgent(ctx context.Context, d AgentDraft) error {
	return s.changeAgent(ctx, d, func(vault logs.ID, p *items.Plain) error {
		p.Title = strings.TrimSpace(d.Name)
		old := p.Agent.Secrets
		p.Agent.Secrets = nil
		for _, sd := range d.Secrets {
			sec, err := s.agentSecret(vault, sd, old)
			if err != nil {
				return err
			}
			p.Agent.Secrets = append(p.Agent.Secrets, sec)
		}
		return s.expireAgent(p.Agent, d.ExpiresDays)
	})
}

// expireAgent sets the end of a record as in AgentDraft.ExpiresDays.
func (s *session) expireAgent(rec *items.AgentRecord, days int) error {
	switch {
	case days < -1 || days > maxExpiresDays:
		return CodeInvalid
	case days == 0:
		rec.Expires = 0
	case days > 0:
		rec.Expires = s.app.now() + uint64(days)*24*60*60
	}
	return nil
}

// changeSecret replaces the secret with the handle by the draft, adds the draft (no handle) or removes the secret (no
// draft). The others stay as they are, also those that a full draft would refuse because their item is gone or was
// changed by somebody else: they are checked at each request (AG-9).
func (s *session) changeSecret(vault logs.ID, rec *items.AgentRecord, handle string, d *AgentSecretDraft) error {
	if handle != "" {
		i := slices.IndexFunc(rec.Secrets, func(x items.AgentSecret) bool { return x.Handle == handle })
		if i < 0 {
			return CodeInvalid
		}
		rec.Secrets = slices.Delete(rec.Secrets, i, i+1)
	}
	if d == nil {
		return nil
	}
	sec, err := s.agentSecret(vault, *d, nil)
	rec.Secrets = append(rec.Secrets, sec)
	return err
}

// changeAgent writes the record that a draft names after change, which gets it with its vault.
func (s *session) changeAgent(ctx context.Context, d AgentDraft, change func(logs.ID, *items.Plain) error) error {
	f, err := s.agentRecord(d)
	if err != nil {
		return err
	}
	seen, _ := s.eng.VaultState(f.Vault).Lookup(items.ID(f.Item)) // zero for a new item
	if d.AgentID != "" && logs.Hash(seen.Blob).String() != d.Revision {
		return CodeChanged
	}
	p := &items.Plain{Type: items.TypeAgent, Title: f.Name, Agent: f.Record} // decrypted for this call: not shared
	if err := change(f.Vault, p); err != nil {
		return err
	}
	slices.SortFunc(p.Agent.Secrets, func(a, b items.AgentSecret) int { return cmp.Compare(a.Handle, b.Handle) })
	if !p.Valid() {
		return CodeInvalid // before the machine is registered
	}
	write := func() error { return s.write(ctx, f.Vault, f.Item, devicelayer.AgentBuild(p.Title, p.Agent, seen)) }
	if d.AgentID != "" {
		return write()
	}
	var unread devicelayer.Unread
	err = s.layer().RegisterAgent(ctx, s.conn, s.machine, true, func() error { return unread.Next(write()) })
	if err != nil {
		return err
	}
	s.machine = nil
	return unread.Err
}

// OpenAgentWindow lets machines ask this account for 10 minutes (05 MA-7) and returns the command to run on the agent's, or on
// that of a broker.
func (b *Bindings) OpenAgentWindow(forBroker bool) (string, error) {
	return on(b, func(ctx context.Context, s *session) (string, error) {
		return s.machineCommand(forBroker), s.conn.OpenMachineWindow(ctx)
	})
}

// CopyAgentCommand copies the command of OpenAgentWindow.
func (b *Bindings) CopyAgentCommand(forBroker bool) (CopyResult, error) {
	return run(b, func(context.Context) (CopyResult, error) {
		command, err := with(b.app, func(s *session) (string, error) { return s.machineCommand(forBroker), nil })
		if err != nil {
			return CopyResult{}, err
		}
		return b.copy(command)
	})
}

// GetWaitingMachines lists the machines that ask this account.
func (b *Bindings) GetWaitingMachines() ([]WaitingMachine, error) {
	return on(b, func(ctx context.Context, s *session) ([]WaitingMachine, error) {
		list, err := devicelayer.WaitingMachines(ctx, s.conn)
		out := make([]WaitingMachine, 0, len(list))
		for _, r := range list {
			out = append(out, WaitingMachine{ID: r.Machine.String(), Name: r.Name})
		}
		return out, err
	})
}

// CompareAgentMachine checks the fingerprint that the user read on a waiting machine; SaveAgent or SaveBroker then registers it.
// CodeInvalid if it is another fingerprint.
func (b *Bindings) CompareAgentMachine(machineID, fingerprint string) error {
	_, err := on(b, func(ctx context.Context, s *session) (struct{}, error) {
		return struct{}{}, s.compareMachine(ctx, machineID, fingerprint)
	})
	return err
}

// GetAgentChoices lists what an agent may be allowed to ask for in a vault; never a value.
func (b *Bindings) GetAgentChoices(vaultID string) ([]AgentChoice, error) {
	return on(b, func(ctx context.Context, s *session) ([]AgentChoice, error) { return s.agentChoices(ctx, vaultID) })
}

// SaveAgent registers the machine compared last as an agent, or changes the record of an existing one (23 AG-1).
func (b *Bindings) SaveAgent(draft AgentDraft) error {
	return b.write(func(ctx context.Context, s *session) error { return s.saveAgent(ctx, draft) })
}

// ChangeAgentSecret changes one secret of an agent of GetAgents, whose revision the app shows (CodeChanged if there is
// another one by now): it replaces the secret with the handle, adds one (no handle) or removes it (no draft).
func (m *Mobile) ChangeAgentSecret(agentID, revision, handle string, draft *AgentSecretDraft) error {
	return m.changeAgent(agentID, revision, func(s *session, vault logs.ID, rec *items.AgentRecord) error {
		return s.changeSecret(vault, rec, handle, draft)
	})
}

// SetAgentExpiry ends an agent of GetAgents after so many days, 0 never; the revision counts as for ChangeAgentSecret.
func (m *Mobile) SetAgentExpiry(agentID, revision string, days int) error {
	return m.changeAgent(agentID, revision, func(s *session, _ logs.ID, rec *items.AgentRecord) error {
		return s.expireAgent(rec, days)
	})
}

func (m *Mobile) changeAgent(id, revision string, change func(*session, logs.ID, *items.AgentRecord) error) error {
	// Without an id it is not found: a new agent is set up on a computer.
	return m.b.write(func(ctx context.Context, s *session) error {
		return s.changeAgent(ctx, AgentDraft{AgentID: id, Revision: revision}, func(vault logs.ID, p *items.Plain) error {
			return change(s, vault, p.Agent)
		})
	})
}
