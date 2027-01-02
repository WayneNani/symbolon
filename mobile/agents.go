package mobile

import (
	"slices"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/agent"
	"github.com/WayneNani/symbolon/internal/vaultapp"
)

// AI agents (spec/23 §5, AG-10, OI-243): the approval screen of the mobile app. A ping only starts the normal sync
// (17 NT-12); the app then asks for the open agent requests that passed this device's checks (AG-9) and shows one at a
// time. The checks, the decision and the value, grant or one-time code it releases are those of the desktop app
// (internal/vaultapp, core/sync): the app sees only what the screen shows, never a value.

// AgentRequests returns the open agent requests that passed this device's checks and that this app did not decide
// yet, oldest first, and those that the agents' records do not allow (AG-31). CodeLocked while the app is locked. It does
// not count as user activity.
func (x *App) AgentRequests() (string, error) { return asJSON(x.m.AgentRequests()) }

// Agents lists the account's agents, by name.
func (x *App) Agents() (string, error) { return asJSON(x.b.GetAgents()) }

// RevokeAgent revokes an agent of Agents at the server and moves its record to the trash.
func (x *App) RevokeAgent(agentID string) error { return x.b.RevokeAgent(agentID) }

// AgentChoices lists what an agent may be allowed to ask for in a vault, by title; never a value. The roles of a broker are
// set up on a computer.
func (x *App) AgentChoices(vaultID string) (string, error) {
	cs, err := x.b.GetAgentChoices(vaultID)
	return asJSON(slices.DeleteFunc(cs, func(c vaultapp.AgentChoice) bool { return c.Role != nil }), err)
}

// SetAgentSecret lets an agent of Agents ask for the secret, given as Agents lists it, in place of its secret with the
// handle, "" for a new one. CodeChanged: the record has another revision by now, and nothing was written.
func (x *App) SetAgentSecret(agentID, revision, handle, secret string) error {
	s, err := fromJSON[vaultapp.AgentSecretView](secret)
	if err != nil {
		return err
	}
	return x.m.ChangeAgentSecret(agentID, revision, handle, &vaultapp.AgentSecretDraft{Handle: s.Handle, ItemID: s.ItemID, Field: s.Field,
		TOTP: s.TOTP, Hosts: strings.Split(s.Destination, ", "), Plain: s.Plain, WindowSeconds: s.WindowSeconds, Allow: s.Allow})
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
	Confirm     string // the confirmation code of the request in the hint (AG-27)
}

// OpenAgentHint opens the slot of a checked ping with the stored table (AG-30) and needs no unlocked app.
// CodeNotFound: the slot holds no fresh request of an agent in the table (the app then says only that there is
// something new).
func OpenAgentHint(table, slot []byte) (*AgentHint, error) {
	name, r, err := agent.OpenHint(table, slot, uint64(time.Now().Unix())) //nolint:gosec // G115: clock seconds
	if err != nil {
		return nil, vaultapp.CodeNotFound
	}
	return &AgentHint{Agent: name, Handle: r.Handle, Destination: r.Destination(), Purpose: r.Purpose,
		Confirm: r.ConfirmCode()}, nil
}

// DecideAgent approves (approve) or denies the request the screen showed, named by its ID and Hash (AG-10, AG-11).
// The core lists and checks the requests again and decides only if the request under the id still has that hash:
// otherwise CodeChanged and nothing is decided (the app says that it is no longer open). CodeNotFound: the request is no
// longer open (decided elsewhere or expired); CodeInvalid: an id or hash that is not hex of the right length.
func (x *App) DecideAgent(id, requestHash string, approve bool) error {
	return x.m.DecideAgent(id, requestHash, approve)
}
