package vaultapp

import (
	"cmp"
	"context"
	"maps"
	"slices"

	"github.com/WayneNani/symbolon/core/agent"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/internal/broker"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// Setting up a symbolon-broker in the app (spec/22 BR-1, 05 §10): its machine waits like that of an agent (agentsetup.go) and
// gets a vault that it reads without asking. The broker's rules, an item of that vault, say what agents can get from it.

// brokerPolicy is the title of the item with the rules, as in packaging/broker/broker.json.
const brokerPolicy = "policy"

// brokerCommand runs on the broker's host, with the paths of packaging/broker: the machine asks, waits for the grant, accepts
// the vault under the name that the rules use, and the service starts.
const brokerCommand = "sudo -u symbolon-broker env SYMBOLON_HOME=/var/lib/symbolon-broker sh -c '%s && symbolon machine accept" +
	" --name broker' && sudo systemctl restart symbolon-broker"

// BrokerView is a machine that reads a vault of the account.
type BrokerView struct {
	MachineID   string `json:"machineId"`
	Fingerprint string `json:"fingerprint"`
	BrokerVault
	// Active: the server accepts the machine. Without it a removal broke off.
	Active bool `json:"active"`
	// PolicyID is the item with the rules, empty without exactly one; Valid: the broker takes them. Roles are what they allow.
	PolicyID string       `json:"policyId"`
	Valid    bool         `json:"valid"`
	Roles    []BrokerRole `json:"roles"`
}

// BrokerVault is a vault that a machine reads or could read.
type BrokerVault struct {
	VaultID string        `json:"vaultId"`
	Vault   string        `json:"vault"`
	Items   []ExposedItem `json:"items"`
}

// BrokerRole is something that a broker issues to agents (22 BR-38).
type BrokerRole struct {
	Name string `json:"name"`
	// SSH: a certificate for Hosts. The others issue tokens, for which the user names the hosts.
	SSH        bool     `json:"ssh"`
	Hosts      []string `json:"hosts"`
	MaxSeconds int      `json:"maxSeconds"`
}

// brokerVault describes a vault with everything that a machine can read in it.
func (s *session) brokerVault(v *vaultInfo) BrokerVault {
	out := BrokerVault{VaultID: v.id.String(), Vault: v.name, Items: []ExposedItem{}}
	var ids []items.ID
	for _, t := range s.eng.VaultState(v.id).Triples() {
		ids = append(ids, t.Item)
	}
	for _, e := range s.layer().Exposed(v.id, ids) {
		out.Items = append(out.Items, exposedItem(e))
	}
	return out
}

// brokerVaults lists the vaults that the account may let a machine read (05 MA-6): its own secrets vaults that nobody else
// ever held.
func (s *session) brokerVaults() []BrokerVault {
	out := []BrokerVault{}
	for _, v := range s.usable() {
		if vl := s.eng.VaultLog(v.id); vl.Kind() == logs.VaultSecrets && machine.OwnerOnly(vl) == nil {
			out = append(out, s.brokerVault(v))
		}
	}
	return out
}

// brokers lists the machines that read a vault. The server says which of them it accepts.
func (s *session) brokers(ctx context.Context) ([]BrokerView, error) {
	registered, err := s.conn.ListMachines(ctx)
	if err != nil {
		return nil, err
	}
	out := []BrokerView{}
	for _, v := range s.vaults {
		id, policy := s.policyOf(v.id)
		for _, p := range devicelayer.Readers(s.eng.VaultLog(v.id)) {
			b := BrokerView{MachineID: p.ID.String(), Fingerprint: crypto.Fingerprint(p.Bundle.Kid()), BrokerVault: s.brokerVault(v),
				PolicyID: id, Valid: policy != nil, Roles: brokerRoles(policy)}
			for _, r := range registered {
				b.Active = b.Active || r.Machine == p.ID && !r.Revoked
			}
			out = append(out, b)
		}
	}
	return out, nil
}

// policyOf returns the item with the rules of the broker of a vault, empty without exactly one, and the rules if they are valid.
func (s *session) policyOf(vault logs.ID) (string, *broker.Policy) {
	var found []*entry
	for k, e := range s.entries {
		if k.vault == vault && e.plain.Title == brokerPolicy && !e.plain.InTrash() {
			found = append(found, e)
		}
	}
	if len(found) != 1 {
		return "", nil
	}
	text, _ := agent.Value(found[0].plain, "") // no value is no policy
	policy, _ := broker.ParsePolicy(text)
	return itemID(found[0].key), policy
}

// brokerRoles lists what a policy allows agents, by name; nil allows nothing.
func brokerRoles(p *broker.Policy) []BrokerRole {
	out := []BrokerRole{}
	if p == nil {
		return out
	}
	for _, r := range p.AgentRoles {
		role := BrokerRole{Name: r.Name, Hosts: []string{}, MaxSeconds: int(r.TTL.Seconds())}
		if r.SSH != nil {
			role.SSH, role.Hosts = true, slices.Sorted(maps.Keys(r.SSH.Hosts))
		}
		out = append(out, role)
	}
	slices.SortFunc(out, func(a, b BrokerRole) int { return cmp.Compare(a.Name, b.Name) })
	return out
}

// brokerChoices lists what agents can get from the brokers of the account.
func (s *session) brokerChoices() []AgentChoice {
	var out []AgentChoice
	for _, v := range s.usable() {
		for _, p := range devicelayer.Readers(s.eng.VaultLog(v.id)) {
			_, policy := s.policyOf(v.id)
			for _, r := range brokerRoles(policy) {
				out = append(out, AgentChoice{Title: r.Name, Fields: []AgentField{}, BrokerID: p.ID.String(), Role: &r})
			}
		}
	}
	return out
}

// agentBroker returns the broker of a secret: that of the record for a role that it already has, else a role of the broker's
// rules. Its key is that of the grant, which a device of this account signed after the comparison (MA-1).
func (s *session) agentBroker(d AgentSecretDraft, old []items.AgentSecret) (*items.AgentBroker, error) {
	for _, x := range old {
		if x.Handle == d.Handle && brokerOf(x) == d.BrokerID && x.Broker.Role == d.Role {
			return x.Broker, nil
		}
	}
	for _, v := range s.usable() {
		_, policy := s.policyOf(v.id)
		if policy == nil || policy.AgentRoles[d.Role] == nil {
			continue
		}
		ssh := policy.AgentRoles[d.Role].SSH
		if ssh != nil && slices.ContainsFunc(d.Hosts, func(h string) bool { return ssh.Hosts[h] == nil }) {
			continue
		}
		for _, p := range devicelayer.Readers(s.eng.VaultLog(v.id)) {
			if p.ID.String() == d.BrokerID {
				kid := p.Bundle.Kid()
				return &items.AgentBroker{Machine: items.ID(p.ID), Kid: kid[:], Role: d.Role, SSH: ssh != nil}, nil
			}
		}
	}
	return nil, CodeInvalid
}

// saveBroker lets the machine compared last read a vault of brokerVaults.
func (s *session) saveBroker(ctx context.Context, vaultID string) error {
	vaults := s.brokerVaults()
	i := slices.IndexFunc(vaults, func(v BrokerVault) bool { return v.VaultID == vaultID })
	if i < 0 || s.machine == nil {
		return CodeNotFound
	}
	id, _ := parseID(vaultID)
	err := s.layer().GrantVault(ctx, s.conn, devicelayer.VaultGrant{Request: s.machine, Typed: s.machine.Fingerprint(), Vault: id,
		Name: vaults[i].Vault, Waits: true, Now: s.app.now()})
	if err == nil {
		s.machine = nil
	}
	return err
}

// removeBroker ends a machine and takes the vaults that it reads from it.
func (s *session) removeBroker(ctx context.Context, machineID string) error {
	id, _ := parseID(machineID)
	var reads []logs.ID
	for _, v := range s.recordVaults() {
		if slices.ContainsFunc(devicelayer.Readers(s.eng.VaultLog(v)), func(p *logs.VaultPrincipal) bool { return p.ID == id }) {
			reads = append(reads, v)
		}
	}
	if len(reads) == 0 {
		return CodeNotFound // an agent is revoked with its record (RevokeAgent)
	}
	return s.asking(ctx, func() error { return s.layer().RemoveMachine(ctx, s.conn, id, reads) })
}

// GetBrokers lists the machines that read a vault without asking.
func (b *Bindings) GetBrokers() ([]BrokerView, error) {
	return on(b, func(ctx context.Context, s *session) ([]BrokerView, error) { return s.brokers(ctx) })
}

// GetBrokerVaults lists the vaults that a broker can be given.
func (b *Bindings) GetBrokerVaults() ([]BrokerVault, error) {
	return on(b, func(_ context.Context, s *session) ([]BrokerVault, error) { return s.brokerVaults(), nil })
}

// SaveBroker lets the machine compared last (CompareAgentMachine) read a vault without asking.
func (b *Bindings) SaveBroker(vaultID string) error {
	return follow(b, func(ctx context.Context, s *session) error { return s.saveBroker(ctx, vaultID) })
}

// RemoveBroker ends a machine of GetBrokers and gives the vaults that it read a new key.
func (b *Bindings) RemoveBroker(machineID string) error {
	return follow(b, func(ctx context.Context, s *session) error { return s.removeBroker(ctx, machineID) })
}
