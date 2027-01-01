package mobile

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/agent"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/vaultapp"
)

// The agent side of the tests (spec/23 AG-1, AG-7): a machine identity of the account, registered at the server.
func (w *world) agentMachine(seed byte) *machine.Machine {
	w.t.Helper()
	l := w.laptop.d.Log()
	m, err := machine.Init(w.ctx, machine.InitParams{Store: sync.NewMemStore(), Platform: bytes.Repeat([]byte{seed}, 32),
		Server: origin, Account: l.Account(), Trust: crypto.Fingerprint(l.GenesisKid()), Now: w.now,
		Dial: func(id *machine.Identity) (sync.Transport, error) {
			w.srv.RegisterAgent(id.ID(), l.Account(), id.Keys().Bundle())
			return w.srv.Session(id.ID()), nil
		}})
	must(w.t, err)
	return m
}

// seal builds a request of the agent with the parameters (under id unless that is the zero id) and its envelope.
func (w *world) seal(m *machine.Machine, p agent.Params, id logs.ID) (*agent.Request, []byte) {
	w.t.Helper()
	owner, err := m.Owner(w.ctx, w.srv.Session(m.Identity().ID()))
	must(w.t, err)
	p.Account, p.Agent = owner.Account(), m.Identity().ID()
	r, err := agent.NewRequest(p, w.now())
	must(w.t, err)
	if id != (logs.ID{}) {
		r.Request = id
	}
	return r, r.Seal(m.Identity().Keys(), owner.Epoch().Identity)
}

// ask stores a request of the agent and returns it.
func (w *world) ask(m *machine.Machine, p agent.Params) *agent.Request {
	w.t.Helper()
	r, env := w.seal(m, p, logs.ID{})
	must(w.t, w.srv.Session(m.Identity().ID()).CreateAgentRequest(w.ctx, r.Request, env, nil))
	return r
}

// decision opens the decision the device stored for the agent's request.
func (w *world) decision(m *machine.Machine, r *agent.Request) (*agent.Decision, error) {
	w.t.Helper()
	ready, env, err := w.srv.Session(m.Identity().ID()).GetAgentDecision(w.ctx, r.Request)
	must(w.t, err)
	if !ready {
		w.t.Fatal("no decision stored")
	}
	return agent.OpenDecision(m.Identity().Keys(), w.laptop.d.Log(), r, env)
}

// agentScene is a paired phone and an agent "claude-ci" whose record (written by the laptop) allows a token through
// the proxy with allow rules, a TOTP code in plain mode and an SSH certificate of a broker role.
type agentScene struct {
	w      *world
	p      *phone
	m      *machine.Machine
	broker *machine.Machine
	key    []byte // the RFC 6238 test key of the TOTP item
}

func newAgentScene(t *testing.T) *agentScene {
	t.Helper()
	w := newWorld(t)
	s := &agentScene{w: w, m: w.agentMachine(3), broker: w.agentMachine(4), key: []byte("12345678901234567890")}
	tok, otp := logs.NewID(), logs.NewID()
	kid, bkid := s.m.Identity().Keys().Kid(), s.broker.Identity().Keys().Kid()
	w.laptop.putIDs(w.laptop.personal(), []logs.ID{tok, otp, logs.NewID()},
		&items.Plain{Type: items.TypeAPIKey, Title: "forgejo token",
			Fields: []items.Field{{Kind: items.KindAPIKey, Value: "tok-123-not-a-secret"}}},
		&items.Plain{Type: items.TypeLogin, Title: "pypi login",
			Fields: []items.Field{{Kind: items.KindPassword, Value: "pw-not-a-secret"}}, TOTP: &items.TOTP{Secret: s.key}},
		&items.Plain{Type: items.TypeAgent, Title: "claude-ci", Agent: &items.AgentRecord{ID: items.ID(s.m.Identity().ID()),
			Kid: kid[:], Secrets: []items.AgentSecret{ // handles in ascending order
				{Handle: "forgejo", Item: items.ID(tok), Hosts: []string{"api.example.org"},
					Allow: []items.AgentRule{{Methods: []string{"GET", "HEAD"}, Path: "/api/v1/repos/**"}}},
				{Handle: "otp", Item: items.ID(otp), Hosts: []string{"pypi.org"}, Plain: true, Window: 120, TOTP: true},
				{Handle: "web", Hosts: []string{"web-01.example.org"}, Window: 120,
					Broker: &items.AgentBroker{Machine: items.ID(s.broker.Identity().ID()), Kid: bkid[:],
						Role: "deploy-ssh", SSH: true}},
			}}})
	s.p = w.phone()
	s.p.pair()
	return s
}

// requests returns the open requests the phone shows.
func (s *agentScene) requests() []*AgentRequest {
	s.w.t.Helper()
	l, err := s.p.app.AgentRequests()
	must(s.w.t, err)
	out := make([]*AgentRequest, 0, l.Len())
	for i := range l.Len() {
		out = append(out, l.Get(i))
	}
	if l.Get(l.Len()) != nil {
		s.w.t.Fatal("a request past the end")
	}
	return out
}

// TestAgentHint (AG-30): the table the unlocked app hands out opens the hint of a fresh request while the app is
// locked; anything else is CodeNotFound.
func TestAgentHint(t *testing.T) {
	s := newAgentScene(t)
	w, app := s.w, s.p.app
	first := w.ask(s.m, agent.Params{Handle: "forgejo", Hosts: []string{"api.example.org"}, Mode: agent.ModeProxy, Window: 60})
	s.requests()
	must(t, app.DecideAgent(first.Request.String(), first.Hash().String(), false))
	d, err := w.decision(s.m, first)
	if !errors.Is(err, agent.ErrDenied) {
		t.Fatal(err)
	}
	table, err := app.AgentHints()
	must(t, err)
	app.Lock()
	_, err = app.AgentHints()
	wantCode(t, err, vaultapp.CodeLocked)

	r, err := agent.NewRequest(agent.Params{Account: first.Account, Agent: first.Agent, Handle: "forgejo",
		Hosts: []string{"api.example.org"}, Mode: agent.ModeProxy, Window: 60, Purpose: "push the tag"}, uint64(time.Now().Unix()))
	must(t, err)
	slot := append(bytes.Clone(r.Agent[:]), r.SealHint(d.HintKey)...)
	h, err := OpenAgentHint(table, slot)
	must(t, err)
	if *h != (AgentHint{Agent: "claude-ci", Handle: "forgejo", Destination: "api.example.org", Purpose: "push the tag"}) {
		t.Fatalf("hint %+v", h)
	}
	_, err = OpenAgentHint(table, make([]byte, len(slot)))
	wantCode(t, err, vaultapp.CodeNotFound)
}

func TestAgentList(t *testing.T) { // spec/23 AG-5
	s := newAgentScene(t)
	app := s.p.app
	l, err := app.Agents()
	must(t, err)
	if l.Len() != 1 || l.Get(1) != nil {
		t.Fatalf("%d agents", l.Len())
	}
	a := l.Get(0)
	if a.Name != "claude-ci" || a.State != "active" || a.Fingerprint != s.m.Identity().Fingerprint() || a.Vault == "" ||
		a.ExpiresAt != "" || a.Secrets.Len() != 3 || a.Secrets.Get(3) != nil {
		t.Fatalf("agent %+v", a)
	}
	got := *a.Secrets.Get(1)
	item := got.ItemID
	got.ItemID, got.Allow = "", nil
	if got != (AgentSecret{Handle: "otp", Secret: "pypi login", Destination: "pypi.org", Plain: true, WindowSeconds: 120, TOTP: true}) || item == "" {
		t.Fatalf("secret %+v", got)
	}
	if s := a.Secrets.Get(0); s.Allow.Len() != 1 || s.Allow.Get(0).Path != "/api/v1/repos/**" || !a.Secrets.Get(2).Broker {
		t.Fatalf("secrets %+v", a.Secrets)
	}
	must(t, app.MoveToTrash(a.ID))
	l, err = app.Agents()
	must(t, err)
	if _, ok := s.w.srv.Session(s.w.laptop.d.Log().Account()).Machines()[s.m.Identity().ID()]; ok || l.Len() != 0 {
		t.Fatal("the agent goes on")
	}
	app.Lock()
	if _, err := app.Agents(); err == nil {
		t.Fatal("agents of a locked app")
	}
}

// TestAgentRights: the app chooses an item, lets the agent ask for it, and takes it back.
func TestAgentRights(t *testing.T) {
	s := newAgentScene(t)
	app := s.p.app
	agentNow := func() *Agent {
		t.Helper()
		l, err := app.Agents()
		must(t, err)
		return l.Get(0)
	}
	a := agentNow()
	cs, err := app.AgentChoices(a.VaultID)
	must(t, err)
	if cs.Len() != 2 || cs.Get(2) != nil {
		t.Fatalf("%d choices", cs.Len())
	}
	tok, otp := cs.Get(0), cs.Get(1)
	if tok.Title != "forgejo token" || tok.TOTP || tok.Foreign || tok.FieldCount() != 2 || tok.Field(2) != nil ||
		*tok.Field(0) != (AgentField{}) || !otp.TOTP || !otp.Field(0).Short && len("pw-not-a-secret") < agent.MinProxyValue {
		t.Fatalf("choices %+v %+v", tok, otp)
	}
	d := NewAgentSecretDraft("git", tok.ItemID, "", false, false, 600)
	d.AddHost("git.example.org")
	d.AddRule("GET,POST", "/repos/**")
	must(t, app.SetAgentSecret(a.ID, a.Revision, "", d))
	for _, err := range []error{app.SetAgentSecret(a.ID, a.Revision, "git", d), app.RemoveAgentSecret(a.ID, a.Revision, "git"),
		app.SetAgentExpiry(a.ID, a.Revision, 30)} {
		wantCode(t, err, vaultapp.CodeChanged)
	}
	wantCode(t, app.SetAgentSecret(a.ID, a.Revision, "git", nil), vaultapp.CodeInvalid)
	a = agentNow()
	git := a.Secrets.Get(1)
	if a.Secrets.Len() != 4 || git.Handle != "git" || git.Destination != "git.example.org" || git.WindowSeconds != 600 ||
		git.Allow.Len() != 1 || git.Allow.Get(0).Methods.Len() != 2 {
		t.Fatalf("added %+v", git)
	}
	s.w.ask(s.m, agent.Params{Handle: "git", Hosts: []string{"git.example.org"}, Mode: agent.ModeProxy, Window: 60})
	if got := s.requests(); len(got) != 1 || got[0].Secret != "forgejo token" {
		t.Fatalf("requests %+v", got)
	}
	wantCode(t, app.RemoveAgentSecret(a.ID, a.Revision, ""), vaultapp.CodeInvalid)
	must(t, app.RemoveAgentSecret(a.ID, a.Revision, "git"))
	if got := s.requests(); len(got) != 0 {
		t.Fatalf("still allowed: %+v", got)
	}
	l, err := app.AgentRequests()
	must(t, err)
	if r := l.Refused(); r.Len() != 1 || r.Get(1) != nil || *r.Get(0) != (AgentRefusal{AgentID: a.ID, Agent: "claude-ci", Handle: "git",
		Destination: "git.example.org", Reason: "secret"}) {
		t.Fatalf("refused %+v", r)
	}
	a = agentNow()
	must(t, app.SetAgentExpiry(a.ID, a.Revision, 30))
	if agentNow().ExpiresAt == "" {
		t.Fatal("no end")
	}
	app.Lock()
	_, err = app.AgentChoices(a.VaultID)
	wantCode(t, err, vaultapp.CodeLocked)
}

func TestAgentRequestsAndDecisions(t *testing.T) { // spec/23 §5, AG-9, AG-10, AG-11, AG-16, AG-20, AG-23, AG-24, AG-27
	s := newAgentScene(t)
	w, app := s.w, s.p.app
	if got := s.requests(); len(got) != 0 {
		t.Fatalf("requests without any: %+v", got)
	}
	key, err := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	must(t, err)
	w.ask(s.m, agent.Params{Handle: "forgejo", Hosts: []string{"evil.example.org"}, Mode: agent.ModeProxy, Window: 60}) // refused (AG-9)
	tok := w.ask(s.m, agent.Params{Handle: "forgejo", Hosts: []string{"api.example.org"}, Mode: agent.ModeProxy, Window: 600,
		Purpose: "push the tag"})
	otp := w.ask(s.m, agent.Params{Handle: "otp", Hosts: []string{"pypi.org"}, Mode: agent.ModePlain, Window: 300})
	ssh := w.ask(s.m, agent.Params{Handle: "web", Hosts: []string{"web-01.example.org"}, Mode: agent.ModeProxy, Window: 60,
		SSHKey: key.PublicBlob()})
	got := s.requests()
	if len(got) != 3 {
		t.Fatalf("%d requests", len(got))
	}
	for i, r := range []*agent.Request{tok, otp, ssh} {
		h := r.Hash()
		if got[i].ID != r.Request.String() || got[i].Hash != logs.Hash(h).String() || got[i].Confirm != r.ConfirmCode() ||
			got[i].Agent != "claude-ci" || got[i].AgentFingerprint != s.m.Identity().Fingerprint() ||
			got[i].Handle != r.Handle || got[i].Destination != r.Destination() || got[i].Mode != r.Mode || got[i].RequestedAt == "" {
			t.Fatalf("request %d: %+v", i, got[i])
		}
	}
	// The token through the proxy: the item's title, the allow rules, the window of the secret (AG-16).
	g := got[0]
	if g.Secret != "forgejo token" || g.Field != "" || g.WindowSeconds != items.DefaultAgentWindow || g.TOTP ||
		g.Broker != "" || g.SSHKey != "" || g.Purpose != "push the tag" || g.Allow.Len() != 1 {
		t.Fatalf("token: %+v", g)
	}
	if r := g.Allow.Get(0); r.Path != "/api/v1/repos/**" || r.Methods.Len() != 2 || r.Methods.Get(0) != "GET" ||
		r.Methods.Get(1) != "HEAD" || g.Allow.Get(1) != nil {
		t.Fatalf("allow rule %+v", r)
	}
	// The TOTP code (AG-23): the item's title, no rules, at most the secret's window; the key is not on the surface.
	g = got[1]
	if !g.TOTP || g.Secret != "pypi login" || g.WindowSeconds != 120 || g.Allow.Len() != 0 || g.Broker != "" ||
		g.SSHKey != "" || g.Purpose != "" {
		t.Fatalf("totp: %+v", g)
	}
	// The SSH certificate (AG-20): the broker role, the broker and the fingerprint of the agent side's key.
	g = got[2]
	if g.SSHKey != key.Fingerprint() || g.Secret != "deploy-ssh" || g.Broker != s.broker.Identity().ID().String() ||
		g.TOTP || g.Allow.Len() != 0 || g.WindowSeconds != 60 {
		t.Fatalf("ssh: %+v", g)
	}

	// Malformed answers decide nothing.
	wantCode(t, app.DecideAgent("zz", got[0].Hash, true), vaultapp.CodeInvalid)
	wantCode(t, app.DecideAgent(got[0].ID, "abcd", true), vaultapp.CodeInvalid)
	wantCode(t, app.DecideAgent(logs.NewID().String(), got[0].Hash, true), vaultapp.CodeNotFound)

	// Approve the token: the value of the item, the rules, the window.
	must(t, app.DecideAgent(got[0].ID, got[0].Hash, true))
	d, err := w.decision(s.m, tok)
	if err != nil || string(d.Value) != "tok-123-not-a-secret" || d.Window != items.DefaultAgentWindow || len(d.Allow) != 1 {
		t.Fatalf("token decision: %v", err)
	}
	// Approve the TOTP code: the code of the device's clock, never the key (AG-24).
	must(t, app.DecideAgent(got[1].ID, got[1].Hash, true))
	d, err = w.decision(s.m, otp)
	want, _, _ := agent.TOTPCode(&items.TOTP{Secret: s.key}, w.now())
	if err != nil || !d.TOTP || string(d.Value) != want {
		t.Fatalf("totp decision: %v", err)
	}
	// Deny the SSH certificate: a signed denial, no grant.
	must(t, app.DecideAgent(got[2].ID, got[2].Hash, false))
	if _, err := w.decision(s.m, ssh); !errors.Is(err, agent.ErrDenied) {
		t.Fatalf("ssh denial: %v", err)
	}
	// Decided requests are not shown again, even if the server keeps listing them (OI-240).
	if got := s.requests(); len(got) != 0 {
		t.Fatalf("decided requests shown: %+v", got)
	}
	w.srv.RevokeAgent(s.m.Identity().ID())
	if got := s.requests(); len(got) != 0 {
		t.Fatalf("after the revocation: %+v", got)
	}

	// Locked: nothing is listed or decided.
	app.Lock()
	_, err = app.AgentRequests()
	wantCode(t, err, vaultapp.CodeLocked)
	wantCode(t, app.DecideAgent(got[0].ID, got[0].Hash, true), vaultapp.CodeLocked)
}

// An SSH request approved on the phone carries a grant for the broker, sealed to it, and no value (AG-18, AG-20).
func TestAgentSSHGrant(t *testing.T) {
	s := newAgentScene(t)
	key, err := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	must(t, err)
	r := s.w.ask(s.m, agent.Params{Handle: "web", Hosts: []string{"web-01.example.org"}, Mode: agent.ModeProxy, Window: 60,
		SSHKey: key.PublicBlob()})
	got := s.requests()
	if len(got) != 1 {
		t.Fatalf("%d requests", len(got))
	}
	must(t, s.p.app.DecideAgent(got[0].ID, got[0].Hash, true))
	d, err := s.w.decision(s.m, r)
	if err != nil || len(d.Grant) == 0 || len(d.Value) != 0 {
		t.Fatalf("ssh decision: %v", err)
	}
	g, _, err := agent.OpenGrant(s.broker.Identity().Keys(), s.broker.Identity().ID(), s.w.laptop.d.Log(),
		s.m.Identity().ID(), r.Request, d.Grant, s.w.now())
	if err != nil || !bytes.Equal(g.SSHKey, key.PublicBlob()) || g.Role != "deploy-ssh" {
		t.Fatalf("grant: %v", err)
	}
}

// A request swapped under the shown id (AG-10): the phone decides nothing, says so (CodeChanged) and lists the
// request it now finds, with another hash and another confirmation code; that one is decided only as shown.
func TestAgentChangedRequest(t *testing.T) {
	s := newAgentScene(t)
	w, app := s.w, s.p.app
	shown := w.ask(s.m, agent.Params{Handle: "forgejo", Hosts: []string{"api.example.org"}, Mode: agent.ModeProxy, Window: 60})
	got := s.requests()
	if len(got) != 1 {
		t.Fatalf("%d requests", len(got))
	}
	swapped, env := w.seal(s.m, agent.Params{Handle: "otp", Hosts: []string{"pypi.org"}, Mode: agent.ModePlain, Window: 300},
		shown.Request)
	s.p.net.relay = func(list []sync.AgentListing) []sync.AgentListing {
		for i := range list {
			list[i].Envelope = env
		}
		return list
	}
	for _, approve := range []bool{true, false} {
		wantCode(t, app.DecideAgent(got[0].ID, got[0].Hash, approve), vaultapp.CodeChanged)
	}
	if ready, _, err := w.srv.Session(s.m.Identity().ID()).GetAgentDecision(w.ctx, shown.Request); err != nil || ready {
		t.Fatalf("a decision was stored: %v", err)
	}
	again := s.requests()
	sh := swapped.Hash()
	if len(again) != 1 || again[0].ID != got[0].ID || again[0].Hash != logs.Hash(sh).String() || !again[0].TOTP ||
		again[0].Confirm != swapped.ConfirmCode() || again[0].Confirm == got[0].Confirm {
		t.Fatalf("shown anew: %+v", again)
	}
	must(t, app.DecideAgent(again[0].ID, again[0].Hash, false))
	if _, err := w.decision(s.m, swapped); !errors.Is(err, agent.ErrDenied) {
		t.Fatalf("denial: %v", err)
	}
}
