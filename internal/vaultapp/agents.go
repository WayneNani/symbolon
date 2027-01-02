package vaultapp

import (
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/agent"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// AI agents (spec/23 §5): the desktop app shows the open agent requests that passed the device's checks (AG-9),
// one dialog at a time, and decides them (AG-11). The server is asked on each poll of the UI; when it lists open
// requests the app syncs first, so that a record written on another device moments ago is known.

// agentSyncEvery is the shortest interval between two syncs that open agent requests start.
const agentSyncEvery = 30 * time.Second

// AgentApproval is an open agent request this device checked, for the approval dialog (AG-10). Agent, Secret,
// Field, Destination, Mode, WindowSeconds and Allow are authenticated by the agent record and the request's signature;
// Purpose is the agent's own claim and is shown as such. Hash is the request_hash of exactly the request shown: the
// answer passes it back, and the app decides only that request (an agent identity can seal several requests under
// one id, and the server chooses which one it lists).
type AgentApproval struct {
	ID   string `json:"id"`
	Hash string `json:"hash"`
	// Confirm is the confirmation code of the request (AG-27), computed here from the request this device checked:
	// the agent side shows the same code for the same request.
	Confirm string `json:"confirm"`
	Agent   string `json:"agent"`
	// AgentFingerprint is the fingerprint of the agent bundle the record pins (AG-10), as compared at registration.
	AgentFingerprint string `json:"agentFingerprint"`
	Secret           string `json:"secret"`
	Field            string `json:"field"`
	Handle           string `json:"handle"`
	// Destination names the hosts the secret may go to, separated by ", ".
	Destination   string `json:"destination"`
	Mode          string `json:"mode"`
	WindowSeconds int    `json:"windowSeconds"`
	// Allow are the secret's allow rules (AG-16); empty: every request to the destination.
	Allow []AgentRule `json:"allow"`
	// Broker is the id of the symbolon-broker that mints a short-lived token for the secret (AG-17; Secret is then
	// the broker role), empty for a value from an item.
	Broker string `json:"broker"`
	// SSHKey is the SHA256 fingerprint of the key the broker certifies for the destination (AG-20; Secret is then
	// the broker role), empty for a token or a value.
	SSHKey string `json:"sshKey"`
	// TOTP marks a secret that releases a one-time code of the item's TOTP configuration (AG-23); the TOTP key stays
	// on the device, and the window ends at the latest with the code's period (WindowSeconds is the most it can be).
	TOTP        bool   `json:"totp"`
	Purpose     string `json:"purpose"`
	RequestedAt string `json:"requestedAt"`
}

// AgentRefusal is an open request that the agent's record does not allow (AG-31). It is shown so that the human learns of
// it; nothing decides it, and what the agent asked for is only its own statement.
type AgentRefusal struct {
	// AgentID is the item id of the agent's record, as in AgentView.
	AgentID string `json:"agentId"`
	Agent   string `json:"agent"`
	Handle  string `json:"handle"`
	// Secret is the title of what the handle names in the record; empty for a handle it does not have.
	Secret      string `json:"secret"`
	Destination string `json:"destination"`
	// Reason is what the record lacks: "secret" (the handle), "host" or "plain" (the value for the agent itself).
	Reason  string `json:"reason"`
	Purpose string `json:"purpose"`
}

// AgentRequests are the open requests by the outcome of the checks (AG-9): Open may be decided, Refused only shown.
type AgentRequests struct {
	Open    []AgentApproval `json:"open"`
	Refused []AgentRefusal  `json:"refused"`
}

// AgentRule is one allow rule of a secret (AG-16): methods and a path pattern.
type AgentRule struct {
	Methods []string `json:"methods"`
	Path    string   `json:"path"`
}

// AgentView is an agent of the account for the list of agents (23 AG-5).
type AgentView struct {
	// ID is the item id of the agent's record.
	ID          string `json:"id"`
	Name        string `json:"name"`
	Fingerprint string `json:"fingerprint"`
	Vault       string `json:"vault"`
	VaultID     string `json:"vaultId"`
	// State is "active", "expired" (the record's end has passed) or "revoked" (the server refuses the agent).
	State string `json:"state"`
	// ExpiresAt is the end of the record; empty without one.
	ExpiresAt string            `json:"expiresAt"`
	Secrets   []AgentSecretView `json:"secrets"`
	// Revision is the revision of the record that this shows.
	Revision string `json:"revision"`
}

// AgentSecretView is a secret an agent may ask for.
type AgentSecretView struct {
	Handle string `json:"handle"`
	// Secret is the title of the item or the broker role; empty for an item that is gone.
	Secret      string `json:"secret"`
	Destination string `json:"destination"`
	// Plain: the agent process may get the value itself (AG-15).
	Plain         bool `json:"plain"`
	WindowSeconds int  `json:"windowSeconds"`
	// ItemID, Field and TOTP say what of which item is released, as in AgentSecretDraft; the secret of a symbolon-broker has
	// none of them, but BrokerID and, for a certificate, SSH.
	ItemID   string      `json:"itemId"`
	Field    string      `json:"field"`
	TOTP     bool        `json:"totp"`
	BrokerID string      `json:"brokerId"`
	SSH      bool        `json:"ssh"`
	Allow    []AgentRule `json:"allow"`
}

// recordVaults returns the ids of all vaults, also of a stopped one: an agent can be revoked at any time.
func (s *session) recordVaults() []logs.ID {
	out := make([]logs.ID, 0, len(s.vaults))
	for _, v := range s.vaults {
		out = append(out, v.id)
	}
	return out
}

// agents lists the account's agents.
func (s *session) agents(ctx context.Context) ([]AgentView, error) {
	list, err := s.layer().Agents(ctx, s.conn, s.recordVaults())
	if err != nil {
		return nil, err
	}
	out := make([]AgentView, 0, len(list))
	for _, a := range list {
		v := AgentView{ID: itemID(key{vault: a.Vault, item: a.Item}), Name: a.Name, Fingerprint: a.Fingerprint(),
			VaultID: a.Vault.String(), State: a.State(s.app.now()), Secrets: make([]AgentSecretView, 0, len(a.Record.Secrets))}
		seen, _ := s.eng.VaultState(a.Vault).Lookup(items.ID(a.Item))
		v.Revision = logs.Hash(seen.Blob).String()
		if info, ok := s.vault(a.Vault); ok {
			v.Vault = info.name
		}
		if a.Record.Expires != 0 {
			v.ExpiresAt = iso(time.Unix(int64(a.Record.Expires), 0)) //nolint:gosec // G115: clock seconds
		}
		for _, sec := range a.Record.Secrets {
			item := ""
			if sec.Broker == nil {
				item = itemID(key{vault: a.Vault, item: logs.ID(sec.Item)})
			}
			v.Secrets = append(v.Secrets, AgentSecretView{Handle: sec.Handle, Secret: s.secretTitle(a.Vault, sec),
				Destination: strings.Join(sec.Hosts, ", "), Plain: sec.Plain, WindowSeconds: int(sec.MaxWindow()), //nolint:gosec // G115: ≤ items.MaxAgentWindow
				ItemID: item, Field: sec.Field, TOTP: sec.TOTP,
				BrokerID: brokerOf(sec), SSH: sec.SSH(), Allow: rulesOf(sec.Allow)})
		}
		out = append(out, v)
	}
	return out, nil
}

// secretTitle names what a secret releases: the broker role or its live item, empty without one.
func (s *session) secretTitle(vault logs.ID, sec items.AgentSecret) string {
	if sec.Broker != nil {
		return sec.Broker.Role
	}
	k := key{vault: vault, item: logs.ID(sec.Item)}
	if e, ok := s.entries[k]; !ok || e.plain.InTrash() {
		return ""
	}
	return s.titleOf(k)
}

// revokeAgent revokes the agent of a record (devicelayer.Session.RevokeAgent).
func (s *session) revokeAgent(ctx context.Context, id string) error {
	e, err := s.anyItem(id)
	if err != nil {
		return err
	}
	if !isAgent(e) {
		return CodeInvalid
	}
	return s.layer().RevokeAgent(ctx, s.conn, e.plain, func() error {
		_, err := s.trash(ctx, []string{id})
		return err
	})
}

// GetAgents lists the account's agents (23 AG-5), by name.
func (b *Bindings) GetAgents() ([]AgentView, error) {
	return on(b, func(ctx context.Context, s *session) ([]AgentView, error) { return s.agents(ctx) })
}

// RevokeAgent revokes an agent of GetAgents at the server and moves its record to the trash (23 AG-5).
func (b *Bindings) RevokeAgent(agentID string) error {
	return b.write(func(ctx context.Context, s *session) error { return s.revokeAgent(ctx, agentID) })
}

// agentVaults returns the ids of the vaults the session synced. Nothing is released from a stopped one (04 HD-11).
func (s *session) agentVaults() []logs.ID {
	out := make([]logs.ID, 0, len(s.vaults))
	for _, v := range s.usable() {
		out = append(out, v.id)
	}
	return out
}

// agentRequests returns the open requests that this app did not decide yet, in the server's order (oldest first); none
// is an empty list. The desktop dialog shows the first open one the user did not close (GetAgentRequests), the mobile
// app lists them (Mobile.AgentRequests).
func (a *App) agentRequests(ctx context.Context) (AgentRequests, error) {
	return online(a, ctx, func(ctx context.Context, s *session) (AgentRequests, error) {
		rs, err := a.agentRequestsLocked(ctx, s)
		if err == nil {
			a.tellAgents(rs.Open)
		}
		return rs, err
	})
}

// tellAgents reports the change of the open requests to the host; a.mu is held.
func (a *App) tellAgents(open []AgentApproval) {
	told := a.toldAgents
	a.toldAgents = map[string]bool{}
	fresh := false
	for _, r := range open {
		if !told[r.Hash] {
			fresh = true
		}
		a.toldAgents[r.Hash] = true
	}
	if fresh {
		a.cfg.OnAgentRequest(true)
	}
	if len(told) > 0 && len(open) == 0 {
		a.cfg.OnAgentRequest(false)
	}
}

func (a *App) agentRequestsLocked(ctx context.Context, s *session) (AgentRequests, error) {
	listed, err := s.conn.ListAgentRequests(ctx)
	if err != nil {
		return AgentRequests{}, err
	}
	out := AgentRequests{Open: []AgentApproval{}}
	if len(listed) == 0 {
		return out, nil
	}
	if a.cfg.Clock.Now().Sub(a.status.last) >= agentSyncEvery {
		a.syncLocked(ctx) // at most every agentSyncEvery, so an agent's requests cannot make the app sync on every poll
		if a.s == nil {
			return AgentRequests{}, CodeLocked // completing a recovery broke off and locked (RB-4)
		}
		s = a.s // the sync may have opened the state again (stored.go)
	}
	vs, err := s.eng.AgentRequests(ctx, s.conn, s.d, s.agentVaults())
	if err != nil {
		return AgentRequests{}, err
	}
	for _, v := range vs {
		if v.Refused != nil {
			out.Refused = append(out.Refused, s.refusalOf(v))
		}
		if v.Err != nil {
			continue
		}
		if a.decidedAgents[v.Server.ID] {
			continue
		}
		out.Open = append(out.Open, *approvalOf(v))
	}
	return out, nil
}

// refusalOf converts the view of a request that the record does not allow.
func (s *session) refusalOf(v sync.AgentRequestView) AgentRefusal {
	r := v.Refused
	out := AgentRefusal{AgentID: itemID(key{vault: v.Agent.Vault, item: v.Agent.Item}), Agent: v.Agent.Name, Handle: r.Handle,
		Destination: r.Destination(), Reason: "secret", Purpose: r.Purpose}
	sec, ok := v.Agent.Record.Secret(r.Handle)
	if !ok {
		return out
	}
	out.Secret, out.Reason = s.secretTitle(v.Agent.Vault, sec), "plain"
	if slices.ContainsFunc(r.Hosts, func(h string) bool { return !sec.AllowsHost(h) }) {
		out.Reason = "host"
	}
	return out
}

// approvalOf converts a checked view.
func approvalOf(v sync.AgentRequestView) *AgentApproval {
	r := v.Request
	h := r.Hash()
	return &AgentApproval{ID: hex.EncodeToString(r.Request[:]), Hash: hex.EncodeToString(h[:]), Confirm: agent.ConfirmCode(h),
		Agent: v.Agent.Name, AgentFingerprint: v.Agent.Fingerprint(), Secret: v.Title,
		Field: v.Secret.Field, Handle: r.Handle, Destination: r.Destination(), Mode: r.Mode, WindowSeconds: int(v.Granted), //nolint:gosec // G115: ≤ items.MaxAgentWindow
		Allow: rulesOf(v.Secret.Allow), Broker: brokerOf(v.Secret), SSHKey: sshKeyOf(v), TOTP: v.Secret.TOTP, Purpose: r.Purpose, RequestedAt: iso(time.Unix(int64(r.Created), 0))} //nolint:gosec // G115: clock seconds
}

// brokerOf returns the broker's machine id in hex, empty for a secret without a broker.
func brokerOf(s items.AgentSecret) string {
	if s.Broker == nil {
		return ""
	}
	return hex.EncodeToString(s.Broker.Machine[:])
}

// sshKeyOf returns the fingerprint of the request's SSH key, empty without one. The device check AG-9 lets a request
// have a key exactly when its secret is one of an SSH broker role (AG-20).
func sshKeyOf(v sync.AgentRequestView) string {
	return v.Request.SSHFingerprint()
}

// rulesOf converts allow rules; none is an empty list, never null.
func rulesOf(rules []items.AgentRule) []AgentRule {
	out := make([]AgentRule, len(rules))
	for i, r := range rules {
		out[i] = AgentRule{Methods: r.Methods, Path: r.Path}
	}
	return out
}

// answerAgent decides the request with the id and the hash the dialog showed: "approve" or "deny" (AG-10, AG-11).
// Another request under the same id is not decided (sync.ErrAgentChanged, CodeIntegrity). The app remembers the ids
// it decided while it runs (OI-240), so a request the server shows again is not asked twice.
func (a *App) answerAgent(ctx context.Context, id, hash, decision string) error {
	approve, ok := map[string]bool{"approve": true, "deny": false}[decision]
	if !ok {
		return CodeInvalid
	}
	return a.decideAgent(ctx, id, hash, approve)
}

// decideAgent approves or denies the request with the id and the hash shown (AG-10, AG-11); see answerAgent.
func (a *App) decideAgent(ctx context.Context, id, hash string, approve bool) error {
	b, err := hexOfLen(id, len(logs.ID{}))
	if err != nil {
		return err
	}
	h, err := hexOfLen(hash, len(logs.Hash{}))
	if err != nil {
		return err
	}
	rid := logs.ID(b)
	_, err = online(a, ctx, func(ctx context.Context, s *session) (struct{}, error) {
		if _, err := s.eng.DecideAgent(ctx, s.conn, s.d, s.agentVaults(), rid, logs.Hash(h), approve); err != nil {
			return struct{}{}, err
		}
		a.decidedAgents[rid] = true
		return struct{}{}, nil
	})
	return err
}

// hexOfLen decodes hex of exactly n bytes; anything else is CodeInvalid.
func hexOfLen(s string, n int) ([]byte, error) {
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, CodeInvalid
	}
	if len(b) != n {
		return nil, CodeInvalid
	}
	return b, nil
}

// AgentRequests returns the open agent requests that the app did not decide yet, oldest first, for the approval screen
// of the mobile app (23 §5, AG-10, AG-31; OI-243). Like
// Bindings.GetAgentRequest it does not count as user activity: the app asks after the sync of every ping and while the
// screen is open, and an agent's requests must not keep the app from locking. The mobile apps have no IPC filter
// (Config.Ready), so there is nothing to wait for.
func (m *Mobile) AgentRequests() (AgentRequests, error) {
	rs, err := m.b.app.agentRequests(context.Background())
	if err != nil {
		return AgentRequests{}, codeOf(err)
	}
	return rs, nil
}

// AgentHints returns the encoded table that opens the hints of push pings while the app is locked (23 AG-30). It holds
// keys: the platform stores it encrypted. Like AgentRequests it does not count as user activity.
func (m *Mobile) AgentHints() ([]byte, error) {
	a := m.b.app
	t, err := online(a, context.Background(), func(ctx context.Context, s *session) (*agent.HintTable, error) {
		return s.eng.AgentHints(ctx, s.d, s.agentVaults())
	})
	if err != nil {
		return nil, codeOf(err)
	}
	return t.Encode(), nil
}

// DecideAgent approves (approve) or denies the agent request the screen showed, named by its id and its request hash
// (AG-10, AG-11), with the checks and the decision of Bindings.AnswerAgentRequest. Only its error for another request
// under the same id differs: CodeChanged instead of CodeIntegrity, so the app says that the request changed and shows
// it anew. Nothing was decided then.
func (m *Mobile) DecideAgent(id, hash string, approve bool) error {
	return do(m.b, func(ctx context.Context) error {
		err := m.b.app.decideAgent(ctx, id, hash, approve)
		if errors.Is(err, sync.ErrAgentChanged) {
			return CodeChanged
		}
		return err
	})
}
