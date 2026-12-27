package broker

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/agent"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/agentclient"
	"github.com/WayneNani/symbolon/internal/machinehost"
	"github.com/WayneNani/symbolon/testing/harness/agentworld"
)

// staticSource serves one vault of fixed secrets (the broker's vault in the end-to-end test; the grant check still
// goes through the broker's machine).
type staticSource struct{ secrets []machine.Secret }

func (s staticSource) Vault(context.Context, string) (machinehost.Vault, error) {
	return machinehost.Vault{Secrets: s.secrets}, nil
}

// recorder keeps the redemptions the agent side posts.
type recorder struct {
	next agentclient.Redeemer
	seen []*agent.Redemption
}

func (r *recorder) Redeem(ctx context.Context, red *agent.Redemption) (*agent.Redeemed, error) {
	r.seen = append(r.seen, red)
	return r.next.Redeem(ctx, red)
}

// TestAgentExchange: an agent asks for a secret with a broker (23 AG-17…AG-19), the owner's device approves, the
// broker opens the grant against the owner's account log through its machine, mints a Forgejo token and seals it to
// the agent; the agent side opens it. The same grant again is refused, and the reaper deletes the token after its
// end (22 BR-38…BR-44; B22, B24).
func TestAgentExchange(t *testing.T) {
	w := agentworld.New(t)
	ag := w.NewAgent()
	br := w.NewAgent() // the broker is a machine of the account
	kid := br.Machine.Identity().Keys().Kid()
	ag.Register("claude-ci", items.AgentSecret{Handle: "forgejo", Hosts: []string{"api.example.org"}, Window: 120,
		Broker: &items.AgentBroker{Machine: items.ID(br.ID()), Kid: kid[:], Role: "forgejo-ci"}})
	now := func() time.Time { return time.Unix(int64(w.Clock), 0) }

	// Forgejo over plain HTTP on the loopback address (BR-38 allows it there).
	svc := newServices(now)
	fj := httptest.NewServer(svc)
	defer fj.Close()
	policy := mustJSON(map[string]any{"v": 1, "audience": audience, "agent_roles": []any{
		map[string]any{"name": "forgejo-ci", "forgejo": map[string]any{"url": fj.URL, "user": "agent-bot",
			"password": "symbolon://broker/agent-bot", "scopes": []string{"write:issue"}}}}})
	src := staticSource{secrets: []machine.Secret{
		{Item: logs.ID{1}, Name: "policy", Fields: []machine.Field{{Kind: items.KindAPIKey, Value: string(policy)}}},
		{Item: logs.ID{2}, Name: "agent-bot", Fields: []machine.Field{{Kind: items.KindUsername, Value: "agent-bot"},
			{Kind: items.KindPassword, Value: botPassword}}},
	}}
	ref, _ := machine.ParseRef("symbolon://broker/policy")
	self := machinehost.NewMachineSource(br.Machine, func(context.Context) (sync.Transport, error) { return br.Session(), nil },
		0, now)
	b := &Broker{Source: src, Self: self, PolicyRef: ref, Now: now, Start: now().Add(-time.Hour), Replay: &ReplayCache{},
		Rates: &RoleRates{}}
	ok(t, b.RefreshPolicy(w.Ctx))
	var audit, logBuf bytes.Buffer
	h := NewHandler(b, NewAudit(now, nil, &audit), slog.New(slog.NewJSONHandler(&logBuf, nil)), now)
	srv := httptest.NewServer(h)
	defer srv.Close()

	// The agent side: asks, the human approves on the next poll, the grant is redeemed at the broker.
	client, err := agentclient.NewBrokerClient(srv.URL, nil)
	ok(t, err)
	rec := &recorder{next: client}
	asker := agentclient.New(ag.Machine, now, func(context.Context, time.Duration) error {
		w.Clock += 2
		w.DecideAll(true)
		return nil
	}, 0).WithBroker(rec)
	r, d, err := asker.Ask(w.Ctx, ag.Session(), agent.Params{Handle: "forgejo", Hosts: []string{"api.example.org"},
		Mode: agent.ModeProxy, Window: 300}, time.Minute, nil)
	ok(t, err)
	if string(d.Value) != forgejoValue(1) || len(d.Grant) != 0 || d.Window > 120 || len(rec.seen) != 1 {
		t.Fatalf("decision: window %d, %d redemptions", d.Window, len(rec.seen))
	}
	if len(svc.created) != 1 || len(svc.live()) != 1 {
		t.Fatal(svc.created)
	}
	// The audit line names the agent, the request and the approving device, not the token.
	if !strings.Contains(audit.String(), `"kind":"agent"`) || !strings.Contains(audit.String(), r.Request.String()) ||
		!strings.Contains(audit.String(), w.Device.Authority().String()) {
		t.Fatal(audit.String())
	}
	noAgentSecret(t, audit.String()+logBuf.String())

	// The same grant again (a replay by the agent side or whoever copied the body) is refused.
	if _, err := client.Redeem(w.Ctx, rec.seen[0]); !errors.Is(err, agentclient.ErrRedeem) ||
		!strings.Contains(err.Error(), "status 401") {
		t.Fatalf("replay: %v", err)
	}
	if len(svc.created) != 1 {
		t.Fatal("a second token")
	}
	// A grant redirected to another agent id does not open (ctx_grant names the agent).
	other := *rec.seen[0]
	other.Agent = br.ID()
	if _, err := client.Redeem(w.Ctx, &other); err == nil || !strings.Contains(err.Error(), "status 401") {
		t.Fatalf("redirected: %v", err)
	}

	// The reaper deletes the token once its end has passed, not before.
	deleted, err := b.ReapTokens(w.Ctx)
	ok(t, err)
	if deleted["forgejo-ci"] != 0 {
		t.Fatal("reaped early")
	}
	w.Clock += 121
	deleted, err = b.ReapTokens(w.Ctx)
	ok(t, err)
	if deleted["forgejo-ci"] != 1 || len(svc.live()) != 0 {
		t.Fatal(deleted, svc.live())
	}
	n, err := VerifyChain(audit.Bytes())
	ok(t, err)
	if n != 3 {
		t.Fatalf("%d audit lines", n)
	}
}
