package harness_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/agent"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/internal/agentclient"
	"github.com/WayneNani/symbolon/testing/harness/agentworld"
)

// TestRule_AG_TOTPKeyStaysOnDevice (23 AG-23…AG-26): an agent with a TOTP secret gets the one-time code the device
// computed at the approval, never the TOTP key: no decision (approval or denial), no envelope the server stores and
// no request of any mode or window the agent chooses carries the key. A request through the proxy is refused on the
// device before the human is asked, and the decision of a code has the size of every other decision.
func TestRule_AG_TOTPKeyStaysOnDevice(t *testing.T) {
	w := agentworld.New(t)
	a := w.NewAgent()
	key := []byte("12345678901234567890") // the RFC 6238 SHA-1 test key
	cfg := &items.TOTP{Secret: key, Digits: 8, Issuer: "PyPI"}
	login := logs.NewID()
	w.Write(login, &items.Plain{Type: items.TypeLogin, Title: "pypi login", TOTP: cfg,
		Fields: []items.Field{{Kind: items.KindPassword, Value: "pw-not-a-secret"}}})
	a.Register("claude-ci", items.AgentSecret{Handle: "otp", Item: items.ID(login), Hosts: []string{"pypi.org"},
		Plain: true, TOTP: true})
	now := func() time.Time { return time.Unix(int64(w.Clock), 0) }
	var envs [][]byte
	var refused []error
	var approve, decided bool
	var at uint64
	asker := agentclient.New(a.Machine, now, func(context.Context, time.Duration) error {
		w.Clock += 2
		for _, v := range w.Views() {
			refused = append(refused, v.Err)
		}
		if decided {
			return nil
		}
		at = w.Clock
		l, _ := w.Session().ListAgentRequests(w.Ctx) // the open requests, before the decision
		if w.DecideAll(approve) == 1 {
			decided = true
		}
		for _, x := range l {
			if ready, env, err := a.Session().GetAgentDecision(w.Ctx, x.ID); ready && err == nil {
				envs = append(envs, env)
			}
		}
		return nil
	}, 0)
	ask := func(mode string, window uint64, timeout time.Duration) (*agent.Decision, error) {
		decided, refused = false, nil
		_, d, err := asker.Ask(w.Ctx, a.Session(), agent.Params{Handle: "otp", Hosts: []string{"pypi.org"}, Mode: mode,
			Window: window}, timeout, nil)
		return d, err
	}

	// Approved: the code of the device's clock at the decision, the window until its period ends.
	approve = true
	for _, window := range []uint64{1, items.MaxAgentWindow} { // at most 4 open requests per machine (AG-8)
		d, err := ask(agent.ModePlain, window, time.Minute)
		if err != nil {
			t.Fatalf("window %d: %v", window, err)
		}
		code, rest, _ := agent.TOTPCode(cfg, at)
		if string(d.Value) != code || !d.TOTP || !agent.ValidCode(d.Value) || d.Window != min(window, rest) {
			t.Fatalf("window %d: decision window %d", window, d.Window)
		}
		if enc, err := cbor.Marshal(d); err != nil || bytes.Contains(enc, key) {
			t.Fatal("the TOTP key is in the decision")
		}
	}
	// Denied: no code.
	approve = false
	if d, err := ask(agent.ModePlain, 60, time.Minute); !errors.Is(err, agent.ErrDenied) || len(d.Value) != 0 || d.TOTP {
		t.Fatalf("denial: %v", err)
	}
	// Through the proxy: refused on the device, never decided; the agent waits in vain.
	approve = true
	if _, err := ask(agent.ModeProxy, 60, 4*time.Second); !errors.Is(err, agentclient.ErrTimeout) {
		t.Fatalf("proxy: %v", err)
	}
	if len(refused) == 0 || !errors.Is(refused[len(refused)-1], agent.ErrTOTPMode) {
		t.Fatalf("proxy refusals: %v", refused)
	}
	// Every stored decision envelope has one size (a code's like a denial's) and none holds the key in clear.
	sizes := map[int]bool{}
	for _, env := range envs {
		sizes[len(env)] = true
		if bytes.Contains(env, key) {
			t.Fatal("the TOTP key is in an envelope")
		}
	}
	if len(sizes) != 1 || len(envs) < 3 {
		t.Fatalf("%d envelopes, sizes %v", len(envs), sizes)
	}
}
