package mobile

import (
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/agent"
	"github.com/WayneNani/symbolon/internal/vaultapp"
)

// AI agents (spec/23 §5, AG-10, OI-243): the approval screen of the mobile app. A ping only starts the normal sync
// (17 NT-12); the app then asks for the open agent requests that passed this device's checks (AG-9) and shows one at a
// time. The checks, the decision and the value, grant or one-time code it releases are those of the desktop app
// (internal/vaultapp, core/sync): the app sees only what the screen shows, never a value.

// AgentRequest is an open agent request as this device checked it, for the approval screen (AG-10). Agent, Secret,
// Field, Destination, Mode, WindowSeconds and Allow are authenticated by the agent record and the request's signature;
// Purpose is the agent's own claim and is shown as such. DecideAgent names the request by ID and Hash.
type AgentRequest struct {
	ID string
	// Hash is the request_hash of exactly the request shown (hex); the screen is keyed by it.
	Hash string
	// Confirm is the confirmation code (AG-27, "K7F3-QX9M"), computed from the checked request: the agent side shows
	// the same code for the same request.
	Confirm string
	// Agent is the record's title; AgentFingerprint the fingerprint of the agent bundle the record pins.
	Agent            string
	AgentFingerprint string
	// Secret is the item's title, for a secret with a broker the broker role (AG-17); Field the field released, ""
	// for the item's value.
	Secret string
	Field  string
	Handle string
	// Destination names the hosts the secret may go to, separated by ", "; Mode is "proxy" or "plain".
	Destination   string
	Mode          string
	WindowSeconds int
	// Allow are the secret's allow rules (AG-16); none: every request to the destination.
	Allow *AgentRuleList
	// Broker is the broker's machine id (hex) of a secret with a broker, "" otherwise; SSHKey is the SHA256
	// fingerprint of the key the broker certifies (AG-20), "" for a token or a value.
	Broker string
	SSHKey string
	// TOTP marks a secret that releases a one-time code (AG-23); the TOTP key stays on the device, and the window ends
	// at the latest with the code's period (WindowSeconds is the most it can be).
	TOTP bool
	// Purpose is the agent's unverified statement, "" without one.
	Purpose string
	// RequestedAt is the RFC 3339 time of the request (the agent's clock, checked within AG-9's bounds).
	RequestedAt string
}

// AgentRule is an allow rule: the methods and a path pattern (AG-16).
type AgentRule struct {
	Methods *StringList
	Path    string
}

// AgentRuleList is a list of allow rules.
type AgentRuleList struct{ v []AgentRule }

// Len returns the number of rules.
func (l *AgentRuleList) Len() int { return len(l.v) }

// Get returns rule i, nil if i is out of range.
func (l *AgentRuleList) Get(i int) *AgentRule { return get(l.v, i) }

// AgentRefusal is an open request that the agent's record does not allow (AG-31): shown, never decided. Reason is what the
// record lacks: "secret" (it has no such Handle, and Secret is ""), "host" or "plain" (the agent wants the value itself).
// AgentID names the agent in Agents; Purpose is the agent's unverified statement.
type AgentRefusal struct {
	AgentID     string
	Agent       string
	Handle      string
	Secret      string
	Destination string
	Reason      string
	Purpose     string
}

// AgentRefusalList is a list of refused requests.
type AgentRefusalList struct{ v []AgentRefusal }

// Len returns the number of refused requests.
func (l *AgentRefusalList) Len() int { return len(l.v) }

// Get returns refused request i, nil if i is out of range.
func (l *AgentRefusalList) Get(i int) *AgentRefusal { return get(l.v, i) }

// AgentRequestList is a list of agent requests that may be decided, with the refused ones beside it.
type AgentRequestList struct {
	v       []AgentRequest
	refused []AgentRefusal
}

// Refused returns the open requests that the agents' records do not allow.
func (l *AgentRequestList) Refused() *AgentRefusalList { return &AgentRefusalList{v: l.refused} }

// Len returns the number of requests.
func (l *AgentRequestList) Len() int { return len(l.v) }

// Get returns request i, nil if i is out of range.
func (l *AgentRequestList) Get(i int) *AgentRequest { return get(l.v, i) }

// AgentRequests returns the open agent requests that passed this device's checks and that this app did not decide
// yet, oldest first; an empty list without any. CodeLocked while the app is locked. It does not count as user activity.
func (x *App) AgentRequests() (*AgentRequestList, error) {
	rs, err := x.m.AgentRequests()
	if err != nil {
		return nil, err
	}
	out := &AgentRequestList{}
	for _, v := range rs.Open {
		out.v = append(out.v, agentRequest(v))
	}
	for _, r := range rs.Refused {
		out.refused = append(out.refused, AgentRefusal(r))
	}
	return out, nil
}

func agentRequest(v vaultapp.AgentApproval) AgentRequest {
	return AgentRequest{ID: v.ID, Hash: v.Hash, Confirm: v.Confirm, Agent: v.Agent, AgentFingerprint: v.AgentFingerprint,
		Secret: v.Secret, Field: v.Field, Handle: v.Handle, Destination: v.Destination, Mode: v.Mode,
		WindowSeconds: v.WindowSeconds, Allow: agentRules(v.Allow), Broker: v.Broker, SSHKey: v.SSHKey, TOTP: v.TOTP,
		Purpose: v.Purpose, RequestedAt: v.RequestedAt}
}

func agentRules(rules []vaultapp.AgentRule) *AgentRuleList {
	out := &AgentRuleList{}
	for _, r := range rules {
		out.v = append(out.v, AgentRule{Methods: stringList(r.Methods), Path: r.Path})
	}
	return out
}

// Agent is an agent of the account (23 AG-5). RevokeAgent ends it; Revision names the state shown for a change.
type Agent struct {
	ID          string
	Name        string
	Fingerprint string
	Vault       string
	VaultID     string
	Revision    string
	// State is "active", "expired" or "revoked" (the server refuses the agent).
	State string
	// ExpiresAt is the RFC 3339 end of the record, "" without one.
	ExpiresAt string
	Secrets   *AgentSecretList
}

// AgentSecret is a secret an agent may ask for: Secret is the item's title or the broker role ("" for an item that is
// gone), Destination the hosts, Plain whether the agent process may get the value itself. ItemID, Field and TOTP say what
// of which item is released; Broker marks a secret of a symbolon-broker, which has none of them.
type AgentSecret struct {
	Handle        string
	Secret        string
	Destination   string
	Plain         bool
	WindowSeconds int
	ItemID        string
	Field         string
	TOTP          bool
	Broker        bool
	Allow         *AgentRuleList
}

// AgentSecretList is a list of an agent's secrets.
type AgentSecretList struct{ v []AgentSecret }

// Len returns the number of secrets.
func (l *AgentSecretList) Len() int { return len(l.v) }

// Get returns secret i, nil if i is out of range.
func (l *AgentSecretList) Get(i int) *AgentSecret { return get(l.v, i) }

// AgentList is a list of agents.
type AgentList struct{ v []Agent }

// Len returns the number of agents.
func (l *AgentList) Len() int { return len(l.v) }

// Get returns agent i, nil if i is out of range.
func (l *AgentList) Get(i int) *Agent { return get(l.v, i) }

// Agents lists the account's agents, by name.
func (x *App) Agents() (*AgentList, error) {
	vs, err := x.b.GetAgents()
	if err != nil {
		return nil, err
	}
	out := make([]Agent, 0, len(vs))
	for _, v := range vs {
		secrets := make([]AgentSecret, 0, len(v.Secrets))
		for _, s := range v.Secrets {
			secrets = append(secrets, AgentSecret{Handle: s.Handle, Secret: s.Secret, Destination: s.Destination, Plain: s.Plain,
				WindowSeconds: s.WindowSeconds, ItemID: s.ItemID, Field: s.Field, TOTP: s.TOTP, Broker: s.BrokerID != "", Allow: agentRules(s.Allow)})
		}
		out = append(out, Agent{ID: v.ID, Name: v.Name, Fingerprint: v.Fingerprint, Vault: v.Vault, VaultID: v.VaultID,
			Revision: v.Revision, State: v.State, ExpiresAt: v.ExpiresAt, Secrets: &AgentSecretList{v: secrets}})
	}
	return &AgentList{v: out}, nil
}

// RevokeAgent revokes an agent of Agents at the server and moves its record to the trash.
func (x *App) RevokeAgent(agentID string) error { return x.b.RevokeAgent(agentID) }

// AgentChoice is an item that an agent of its vault may be allowed to ask for; never a value. Foreign marks an item that
// somebody else changed last: an agent gets it only after the user saved it again (AG-9).
type AgentChoice struct {
	ItemID  string
	Title   string
	TOTP    bool
	Foreign bool
	fields  []AgentField
}

// AgentField is a field of an AgentChoice, "" for the item's value. Short: only for the agent process itself (PX-12).
type AgentField struct {
	Name  string
	Short bool
}

// FieldCount returns the number of fields.
func (c *AgentChoice) FieldCount() int { return len(c.fields) }

// Field returns field i, nil if i is out of range.
func (c *AgentChoice) Field(i int) *AgentField { return get(c.fields, i) }

// AgentChoiceList is a list of choices.
type AgentChoiceList struct{ v []AgentChoice }

// Len returns the number of choices.
func (l *AgentChoiceList) Len() int { return len(l.v) }

// Get returns choice i, nil if i is out of range.
func (l *AgentChoiceList) Get(i int) *AgentChoice { return get(l.v, i) }

// AgentChoices lists what an agent may be allowed to ask for in a vault, by title.
func (x *App) AgentChoices(vaultID string) (*AgentChoiceList, error) {
	cs, err := x.b.GetAgentChoices(vaultID)
	if err != nil {
		return nil, err
	}
	out := &AgentChoiceList{}
	for _, c := range cs {
		if c.Role != nil {
			continue // set up on a computer
		}
		choice := AgentChoice{ItemID: c.ItemID, Title: c.Title, TOTP: c.TOTP, Foreign: c.Foreign}
		for _, f := range c.Fields {
			choice.fields = append(choice.fields, AgentField(f))
		}
		out.v = append(out.v, choice)
	}
	return out, nil
}

// AgentSecretDraft is a secret for SetAgentSecret; hosts and allow rules are added one by one.
type AgentSecretDraft struct{ d vaultapp.AgentSecretDraft }

// NewAgentSecretDraft starts a draft: the handle the agent asks with, the item with its field ("" for its value) or its
// one-time code (totp), whether the agent process gets the value itself (plain) and the longest window.
func NewAgentSecretDraft(handle, itemID, field string, totp, plain bool, windowSeconds int) *AgentSecretDraft {
	return &AgentSecretDraft{d: vaultapp.AgentSecretDraft{Handle: handle, ItemID: itemID, Field: field, TOTP: totp, Plain: plain,
		WindowSeconds: windowSeconds}}
}

// AddHost adds a destination.
func (d *AgentSecretDraft) AddHost(host string) { d.d.Hosts = append(d.d.Hosts, host) }

// AddRule adds an allow rule (AG-16): methods separated by commas and a path pattern.
func (d *AgentSecretDraft) AddRule(methods, path string) {
	d.d.Allow = append(d.d.Allow, vaultapp.AgentRule{Methods: strings.Split(methods, ","), Path: path})
}

// SetAgentSecret lets an agent of Agents ask for the draft in place of its secret with the handle, "" for a new one.
// CodeChanged: the record has another revision by now, and nothing was written.
func (x *App) SetAgentSecret(agentID, revision, handle string, draft *AgentSecretDraft) error {
	if draft == nil {
		return vaultapp.CodeInvalid
	}
	return x.m.ChangeAgentSecret(agentID, revision, handle, &draft.d)
}

// RemoveAgentSecret takes the secret with the handle from an agent; its last one stays (CodeInvalid). CodeChanged as for
// SetAgentSecret.
func (x *App) RemoveAgentSecret(agentID, revision, handle string) error {
	if handle == "" {
		return vaultapp.CodeInvalid
	}
	return x.m.ChangeAgentSecret(agentID, revision, handle, nil)
}

// SetAgentExpiry ends an agent after so many days, 0 never. CodeChanged as for SetAgentSecret.
func (x *App) SetAgentExpiry(agentID, revision string, days int) error {
	return x.m.SetAgentExpiry(agentID, revision, days)
}

// AgentHints returns the table that opens the hints of push pings while the app is locked (AG-30): the agents' names
// and hint keys. The app stores it encrypted and replaces it after every unlock and sync; CodeLocked while the app is
// locked.
func (x *App) AgentHints() ([]byte, error) { return x.m.AgentHints() }

// AgentHint is what the notification of a locked app says about an agent request (AG-30). Agent is the record's title;
// the rest is the agent's own statement, not checked against its record: only the unlocked app does that (AG-9).
type AgentHint struct {
	Agent       string
	Handle      string
	Destination string
	Purpose     string // "" without one
}

// OpenAgentHint opens the slot of a checked ping with the stored table (AG-30) and needs no unlocked app.
// CodeNotFound: the slot holds no fresh request of an agent in the table (the app then says only that there is
// something new).
func OpenAgentHint(table, slot []byte) (*AgentHint, error) {
	name, r, err := agent.OpenHint(table, slot, uint64(time.Now().Unix())) //nolint:gosec // G115: clock seconds
	if err != nil {
		return nil, vaultapp.CodeNotFound
	}
	return &AgentHint{Agent: name, Handle: r.Handle, Destination: r.Destination(), Purpose: r.Purpose}, nil
}

// DecideAgent approves (approve) or denies the request the screen showed, named by its ID and Hash (AG-10, AG-11).
// The core lists and checks the requests again and decides only if the request under the id still has that hash:
// otherwise CodeChanged and nothing is decided (the app shows the request anew). CodeNotFound: the request is no
// longer open (decided elsewhere or expired); CodeInvalid: an id or hash that is not hex of the right length.
func (x *App) DecideAgent(id, requestHash string, approve bool) error {
	return x.m.DecideAgent(id, requestHash, approve)
}
