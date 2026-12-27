package mobile

import (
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

// AgentRequestList is a list of agent requests.
type AgentRequestList struct{ v []AgentRequest }

// Len returns the number of requests.
func (l *AgentRequestList) Len() int { return len(l.v) }

// Get returns request i, nil if i is out of range.
func (l *AgentRequestList) Get(i int) *AgentRequest { return get(l.v, i) }

// AgentRequests returns the open agent requests that passed this device's checks and that this app did not decide
// yet, oldest first; an empty list without any. CodeLocked while the app is locked. It does not count as user activity.
func (x *App) AgentRequests() (*AgentRequestList, error) {
	vs, err := x.m.AgentRequests()
	if err != nil {
		return nil, err
	}
	out := make([]AgentRequest, 0, len(vs))
	for _, v := range vs {
		out = append(out, agentRequest(v))
	}
	return &AgentRequestList{v: out}, nil
}

func agentRequest(v vaultapp.AgentApproval) AgentRequest {
	rules := make([]AgentRule, 0, len(v.Allow))
	for _, r := range v.Allow {
		rules = append(rules, AgentRule{Methods: stringList(r.Methods), Path: r.Path})
	}
	return AgentRequest{ID: v.ID, Hash: v.Hash, Confirm: v.Confirm, Agent: v.Agent, AgentFingerprint: v.AgentFingerprint,
		Secret: v.Secret, Field: v.Field, Handle: v.Handle, Destination: v.Destination, Mode: v.Mode,
		WindowSeconds: v.WindowSeconds, Allow: &AgentRuleList{v: rules}, Broker: v.Broker, SSHKey: v.SSHKey, TOTP: v.TOTP,
		Purpose: v.Purpose, RequestedAt: v.RequestedAt}
}

// Agent is an agent of the account (23 AG-5). RevokeAgent ends it.
type Agent struct {
	ID          string
	Name        string
	Fingerprint string
	Vault       string
	// State is "active", "expired" or "revoked" (the server refuses the agent).
	State string
	// ExpiresAt is the RFC 3339 end of the record, "" without one.
	ExpiresAt string
	Secrets   *AgentSecretList
}

// AgentSecret is a secret an agent may ask for: Secret is the item's title or the broker role ("" for an item that is
// gone), Destination the hosts, Plain whether the agent process may get the value itself.
type AgentSecret struct {
	Handle        string
	Secret        string
	Destination   string
	Plain         bool
	WindowSeconds int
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
				WindowSeconds: s.WindowSeconds})
		}
		out = append(out, Agent{ID: v.ID, Name: v.Name, Fingerprint: v.Fingerprint, Vault: v.Vault, State: v.State,
			ExpiresAt: v.ExpiresAt, Secrets: &AgentSecretList{v: secrets}})
	}
	return &AgentList{v: out}, nil
}

// RevokeAgent revokes an agent of Agents at the server and moves its record to the trash.
func (x *App) RevokeAgent(agentID string) error { return x.b.RevokeAgent(agentID) }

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
