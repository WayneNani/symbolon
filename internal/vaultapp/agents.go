package vaultapp

import (
	"context"
	"encoding/hex"
	"time"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// AI agents (spec/23 §5): the desktop app shows the open agent requests that passed the device's checks (AG-9),
// one dialog at a time, and decides them (AG-11). The server is asked on each poll of the UI; when it lists open
// requests the app syncs first, so that a record written on another device moments ago is known.

// agentSyncEvery is the shortest interval between two syncs that open agent requests start.
const agentSyncEvery = 30 * time.Second

// AgentApproval is an open agent request this device checked, for the approval dialog (AG-10). Agent, Secret,
// Field, Destination, Mode and WindowSeconds are authenticated by the agent record and the request's signature;
// Purpose is the agent's own claim and is shown as such.
type AgentApproval struct {
	ID            string `json:"id"`
	Agent         string `json:"agent"`
	Secret        string `json:"secret"`
	Field         string `json:"field"`
	Handle        string `json:"handle"`
	Destination   string `json:"destination"`
	Mode          string `json:"mode"`
	WindowSeconds int    `json:"windowSeconds"`
	Purpose       string `json:"purpose"`
	RequestedAt   string `json:"requestedAt"`
}

// agentVaults returns the ids of the vaults the session synced.
func (s *session) agentVaults() []logs.ID {
	out := make([]logs.ID, 0, len(s.vaults))
	for _, v := range s.vaults {
		out = append(out, v.id)
	}
	return out
}

// agentRequest returns the oldest open request that passed the checks and that this app did not decide yet, nil if
// there is none.
func (a *App) agentRequest(ctx context.Context) (*AgentApproval, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s, err := a.session()
	if err != nil {
		return nil, err
	}
	listed, err := s.conn.ListAgentRequests(ctx)
	if err != nil {
		return nil, err
	}
	if len(listed) == 0 {
		return nil, nil
	}
	if a.cfg.Clock.Now().Sub(a.status.last) >= agentSyncEvery {
		a.syncLocked(ctx) // at most every agentSyncEvery, so an agent's requests cannot make the app sync on every poll
	}
	vs, err := s.eng.AgentRequests(ctx, s.conn, s.d, s.agentVaults())
	if err != nil {
		return nil, err
	}
	for _, v := range vs {
		if v.Err != nil {
			continue
		}
		if a.decidedAgents[v.Server.ID] {
			continue
		}
		return approvalOf(v), nil
	}
	return nil, nil
}

// approvalOf converts a checked view.
func approvalOf(v sync.AgentRequestView) *AgentApproval {
	r := v.Request
	return &AgentApproval{ID: hex.EncodeToString(r.Request[:]), Agent: v.Agent.Name, Secret: v.Title,
		Field: v.Secret.Field, Handle: r.Handle, Destination: r.Host, Mode: r.Mode, WindowSeconds: int(v.Granted), //nolint:gosec // G115: ≤ 3600
		Purpose: r.Purpose, RequestedAt: iso(time.Unix(int64(r.Created), 0))} //nolint:gosec // G115: clock seconds
}

// answerAgent decides one request: "approve" or "deny" (AG-11). The app remembers the ids it decided while it runs
// (OI-240), so a request the server shows again is not asked twice.
func (a *App) answerAgent(ctx context.Context, id, decision string) error {
	approve, ok := map[string]bool{"approve": true, "deny": false}[decision]
	if !ok {
		return CodeInvalid
	}
	b, err := hex.DecodeString(id)
	if err != nil {
		return CodeInvalid
	}
	if len(b) != len(logs.ID{}) {
		return CodeInvalid
	}
	rid := logs.ID(b)
	a.mu.Lock()
	defer a.mu.Unlock()
	s, err := a.session()
	if err != nil {
		return err
	}
	if _, err := s.eng.DecideAgent(ctx, s.conn, s.d, s.agentVaults(), rid, approve); err != nil {
		return err
	}
	a.decidedAgents[rid] = true
	return nil
}
