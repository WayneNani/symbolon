package harness_test

import (
	"bytes"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/agent"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/agentproxy"
)

// TestRule_AG_ConfirmCodeMatches (23 AG-27, PX-19): the confirmation code the agent side shows once its request is
// stored equals the code the device shows for the request it checked (AG-9), so the human can match the dialog to
// the session that asked. A second session of the same agent identity asking at the same time shows another code;
// so does a request a compromised identity swapped in under the same id, and the proxy answers with the code of the
// request whose approval it used.
func TestRule_AG_ConfirmCodeMatches(t *testing.T) {
	s := newAgentScene(t)
	var agentSide, deviceSide []string
	s.human = func() {
		for _, v := range s.w.Views() {
			if v.Err == nil {
				deviceSide = append(deviceSide, v.Request.ConfirmCode())
			}
		}
		s.w.DecideAll(true)
	}
	r, _, err := s.asker.Ask(s.w.Ctx, s.a.Session(), forgejo(), time.Minute, func(r *agent.Request) {
		agentSide = append(agentSide, r.ConfirmCode())
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(agentSide) != 1 || len(deviceSide) != 1 || agentSide[0] != deviceSide[0] || r.ConfirmCode() != agentSide[0] {
		t.Fatalf("agent side %q, device side %q", agentSide, deviceSide)
	}

	// Two sessions of one identity ask for the same secret at once: two dialogs, two codes, each matching its own
	// session's output.
	keys := s.a.Machine.Identity().Keys()
	identity := s.w.Device.Log().Epoch().Identity
	seal := func(p agent.Params, id logs.ID) (*agent.Request, sync.AgentListing) {
		p.Account, p.Agent = s.w.Account(), s.a.ID()
		r, err := agent.NewRequest(p, s.w.Clock)
		if err != nil {
			t.Fatal(err)
		}
		if id != (logs.ID{}) {
			r.Request = id
		}
		return r, sync.AgentListing{ID: r.Request, Machine: s.a.ID(), Envelope: r.Seal(keys, identity)}
	}
	mine, e1 := seal(forgejo(), logs.ID{})
	other, e2 := seal(forgejo(), logs.ID{})
	relay := &listing{Session: s.w.Session(), list: []sync.AgentListing{e1, e2}}
	vs, err := s.w.Eng.AgentRequests(s.w.Ctx, relay, s.w.Device, []logs.ID{s.w.Vault})
	if err != nil || len(vs) != 2 || vs[0].Err != nil || vs[1].Err != nil {
		t.Fatalf("views: %v", err)
	}
	if vs[0].Request.ConfirmCode() != mine.ConfirmCode() || vs[1].Request.ConfirmCode() != other.ConfirmCode() ||
		mine.ConfirmCode() == other.ConfirmCode() {
		t.Fatal("concurrent sessions are not told apart")
	}
	// A request swapped in under the shown id (AG-10) has another code than the one the agent printed.
	swapped, e3 := seal(agent.Params{Handle: "forgejo", Hosts: []string{"api.example.org"}, Mode: agent.ModeProxy, Window: 60},
		mine.Request)
	relay.list = []sync.AgentListing{e3}
	vs, err = s.w.Eng.AgentRequests(s.w.Ctx, relay, s.w.Device, []logs.ID{s.w.Vault})
	if err != nil || len(vs) != 1 || vs[0].Err != nil || vs[0].Request.ConfirmCode() != swapped.ConfirmCode() ||
		swapped.ConfirmCode() == mine.ConfirmCode() {
		t.Fatalf("swapped request: %v", err)
	}

	// Through the proxy: the log names the code before the decision, the answer the same code.
	p := newAgentScene(t)
	deviceSide = nil
	p.human = func() {
		for _, v := range p.w.Views() {
			if v.Err == nil {
				deviceSide = append(deviceSide, v.Request.ConfirmCode())
			}
		}
		p.w.DecideAll(true)
	}
	logbuf := &bytes.Buffer{}
	px := proxyScene(t, p, &echoAPI{}, logbuf, 0)
	w := proxyGet(px, "http://api.example.org/", "token "+agentproxy.Placeholder("forgejo"))
	if len(deviceSide) != 1 || w.Header().Get(agentproxy.ConfirmHeader) != "forgejo="+deviceSide[0] ||
		!bytes.Contains(logbuf.Bytes(), []byte(`"confirm":"`+deviceSide[0]+`"`)) {
		t.Fatalf("proxy: %q, device %q, log %s", w.Header().Get(agentproxy.ConfirmHeader), deviceSide, logbuf)
	}
}
