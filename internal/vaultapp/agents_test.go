package vaultapp

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/agent"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// agentOf creates an agent identity of the phone's account and registers it with the server (spec/23 AG-1); the
// phone writes the record for "forgejo" at api.example.org.
func (w *world) agentOf(t *testing.T) *machine.Machine {
	t.Helper()
	m := w.agentMachine(t)
	sec := logs.NewID()
	w.phone.put(w.phone.personal(), sec, &items.Plain{Type: items.TypeAPIKey, Title: "forgejo token",
		Fields: []items.Field{{Kind: items.KindAPIKey, Value: "tok-123-not-a-secret"}}})
	kid := m.Identity().Keys().Kid()
	w.phone.put(w.phone.personal(), logs.NewID(), &items.Plain{Type: items.TypeAgent, Title: "claude-ci",
		Agent: &items.AgentRecord{ID: items.ID(m.Identity().ID()), Kid: kid[:], Secrets: []items.AgentSecret{
			{Handle: "forgejo", Item: items.ID(sec), Field: "", Hosts: []string{"api.example.org"},
				Allow: []items.AgentRule{{Methods: []string{"GET", "HEAD"}, Path: "/api/v1/repos/**"}}}}}})
	return m
}

// agentMachine creates an agent identity of the phone's account and registers it with the server (AG-1).
func (w *world) agentMachine(t *testing.T) *machine.Machine {
	t.Helper()
	l := w.phone.d.Log()
	m, err := machine.Init(w.ctx, machine.InitParams{Store: sync.NewMemStore(), Platform: bytes.Repeat([]byte{3}, 32),
		Server: origin, Account: l.Account(), Trust: crypto.Fingerprint(l.GenesisKid()), Now: w.now,
		Dial: func(id *machine.Identity) (sync.Transport, error) {
			w.srv.RegisterAgent(id.ID(), l.Account(), id.Keys().Bundle())
			return w.srv.Session(id.ID()), nil
		}})
	must(t, err)
	return m
}

// ask stores a request of the agent and returns it.
func (w *world) ask(t *testing.T, m *machine.Machine, host string) *agent.Request {
	t.Helper()
	return w.askFor(t, m, agent.Params{Handle: "forgejo", Hosts: []string{host}, Mode: agent.ModeProxy, Window: 300,
		Purpose: "push the tag"})
}

// askFor stores a request of the agent with the parameters and returns it.
func (w *world) askFor(t *testing.T, m *machine.Machine, p agent.Params) *agent.Request {
	t.Helper()
	owner, err := m.Owner(w.ctx, w.srv.Session(m.Identity().ID()))
	must(t, err)
	p.Account, p.Agent = owner.Account(), m.Identity().ID()
	r, err := agent.NewRequest(p, w.now())
	must(t, err)
	must(t, w.srv.Session(m.Identity().ID()).CreateAgentRequest(w.ctx, r.Request, r.Seal(m.Identity().Keys(),
		owner.Epoch().Identity), nil))
	return r
}

func TestAgentApprovalDialog(t *testing.T) { // spec/23 §5, AG-10, AG-11
	w, x := paired(t)
	none, err := firstAgentRequest(x.b)
	must(t, err)
	if none != nil {
		t.Fatal("a request without any")
	}
	m := w.agentOf(t)
	w.ask(t, m, "evil.example.org") // refused by the record: never shown
	r := w.ask(t, m, "api.example.org")
	got, err := firstAgentRequest(x.b)
	must(t, err)
	if got != nil {
		t.Fatal("shown before the app synced the record (the last sync is less than 30 s old)")
	}
	w.clock.advance(agentSyncEvery)
	got, err = firstAgentRequest(x.b)
	must(t, err)
	if got == nil || got.Agent != "claude-ci" || got.Secret != "forgejo token" || got.Destination != "api.example.org" ||
		got.Mode != "proxy" || got.WindowSeconds != items.DefaultAgentWindow || got.Purpose != "push the tag" ||
		got.Handle != "forgejo" || got.Field != "" || got.RequestedAt == "" {
		t.Fatalf("approval %+v", got)
	}
	if len(got.Allow) != 1 || got.Allow[0].Path != "/api/v1/repos/**" || len(got.Allow[0].Methods) != 2 {
		t.Fatalf("allow %+v", got.Allow)
	}
	if got.Broker != "" {
		t.Fatalf("broker %q", got.Broker)
	}
	if b := brokerOf(items.AgentSecret{Broker: &items.AgentBroker{Machine: items.ID{0xb0}}}); b != "b0"+strings.Repeat("0", 30) {
		t.Fatalf("brokerOf %q", b)
	}
	if got.SSHKey != "" {
		t.Fatalf("ssh key %q", got.SSHKey)
	}
	key, err := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	must(t, err)
	sv := sync.AgentRequestView{Request: &agent.Request{SSHKey: key.PublicBlob()},
		Secret: items.AgentSecret{Broker: &items.AgentBroker{SSH: true}}}
	if f := sshKeyOf(sv); f != key.Fingerprint() {
		t.Fatalf("sshKeyOf %q", f)
	}
	if b, _ := json.Marshal(rulesOf(nil)); string(b) != "[]" {
		t.Fatalf("no rules encode as %s", b)
	}
	if h := r.Hash(); got.Hash != hex.EncodeToString(h[:]) {
		t.Fatal("approval hash")
	}
	// AG-27, AG-10: the code of the request the agent sent, the fingerprint of the pinned agent bundle.
	if got.Confirm != r.ConfirmCode() || got.AgentFingerprint != m.Identity().Fingerprint() {
		t.Fatalf("confirm %q, fingerprint %q", got.Confirm, got.AgentFingerprint)
	}
	wantCode(t, x.b.AnswerAgentRequest(got.ID, got.Hash, "maybe"), CodeInvalid)
	wantCode(t, x.b.AnswerAgentRequest("zz", got.Hash, "approve"), CodeInvalid)
	wantCode(t, x.b.AnswerAgentRequest("abcd", got.Hash, "approve"), CodeInvalid)
	wantCode(t, x.b.AnswerAgentRequest(got.ID, "zz", "approve"), CodeInvalid)
	wantCode(t, x.b.AnswerAgentRequest(got.ID, "abcd", "approve"), CodeInvalid)
	// Another request than the one shown under the same id (AG-10): not decided.
	wantCode(t, x.b.AnswerAgentRequest(got.ID, hex.EncodeToString(make([]byte, len(logs.Hash{}))), "approve"),
		CodeIntegrity)
	if x.app.decidedAgents[r.Request] {
		t.Fatal("a refused answer is remembered")
	}
	must(t, x.b.AnswerAgentRequest(got.ID, got.Hash, "approve"))
	ready, env, err := w.srv.Session(m.Identity().ID()).GetAgentDecision(w.ctx, r.Request)
	must(t, err)
	d, err := agent.OpenDecision(m.Identity().Keys(), w.phone.d.Log(), r, env)
	if !ready || err != nil || string(d.Value) != "tok-123-not-a-secret" {
		t.Fatalf("decision: %v %v", ready, err)
	}
	if next, err := firstAgentRequest(x.b); err != nil || next != nil {
		t.Fatalf("after the decision: %+v %v", next, err)
	}

	// A denial; the id is remembered even if the server shows the request again.
	r2 := w.ask(t, m, "api.example.org")
	got, err = firstAgentRequest(x.b)
	must(t, err)
	must(t, x.b.AnswerAgentRequest(got.ID, got.Hash, "deny"))
	ready, env, _ = w.srv.Session(m.Identity().ID()).GetAgentDecision(w.ctx, r2.Request)
	if _, err := agent.OpenDecision(m.Identity().Keys(), w.phone.d.Log(), r2, env); !ready || !errors.Is(err, agent.ErrDenied) {
		t.Fatalf("denial: %v", err)
	}
	x.app.decidedAgents[logs.ID{1}] = true
	wantCode(t, x.b.AnswerAgentRequest(hexOf(logs.ID{1}), got.Hash, "approve"), CodeNotFound)

	// Locked: no request, no answer.
	must(t, x.b.Lock())
	_, err = firstAgentRequest(x.b)
	wantCode(t, err, CodeLocked)
	wantCode(t, x.b.AnswerAgentRequest(got.ID, got.Hash, "approve"), CodeLocked)
}

// A TOTP secret (AG-23): the dialog says so (the UI shows that the key stays on the device), and the approval
// releases the code of the device's clock.
func TestAgentApprovalTOTP(t *testing.T) {
	w, x := paired(t)
	m := w.agentMachine(t)
	key := []byte("12345678901234567890") // the RFC 6238 SHA-1 test key
	login := logs.NewID()
	w.phone.put(w.phone.personal(), login, &items.Plain{Type: items.TypeLogin, Title: "pypi login",
		Fields: []items.Field{{Kind: items.KindPassword, Value: "pw-not-a-secret"}}, TOTP: &items.TOTP{Secret: key}})
	kid := m.Identity().Keys().Kid()
	w.phone.put(w.phone.personal(), logs.NewID(), &items.Plain{Type: items.TypeAgent, Title: "claude-ci",
		Agent: &items.AgentRecord{ID: items.ID(m.Identity().ID()), Kid: kid[:], Secrets: []items.AgentSecret{
			{Handle: "otp", Item: items.ID(login), Hosts: []string{"pypi.org"}, Plain: true, Window: 120, TOTP: true}}}})
	r := w.askFor(t, m, agent.Params{Handle: "otp", Hosts: []string{"pypi.org"}, Mode: agent.ModePlain, Window: 300})
	w.clock.advance(agentSyncEvery)
	got, err := firstAgentRequest(x.b)
	must(t, err)
	if got == nil || !got.TOTP || got.Secret != "pypi login" || got.Mode != "plain" || got.WindowSeconds != 120 ||
		got.Field != "" || got.Broker != "" || got.SSHKey != "" {
		t.Fatalf("approval %+v", got)
	}
	if b, _ := json.Marshal(got); bytes.Contains(b, key) {
		t.Fatal("the TOTP key reaches the UI")
	}
	must(t, x.b.AnswerAgentRequest(got.ID, got.Hash, "approve"))
	ready, env, err := w.srv.Session(m.Identity().ID()).GetAgentDecision(w.ctx, r.Request)
	must(t, err)
	d, err := agent.OpenDecision(m.Identity().Keys(), w.phone.d.Log(), r, env)
	if !ready || err != nil || !d.TOTP {
		t.Fatalf("decision: %v %v", ready, err)
	}
	code, _, _ := agent.TOTPCode(&items.TOTP{Secret: key}, w.now())
	if string(d.Value) != code {
		t.Fatal("not the code of the device's clock")
	}
}

func TestAgentDialogFailures(t *testing.T) {
	w, x := paired(t)
	m := w.agentOf(t)
	w.ask(t, m, "api.example.org")
	w.clock.advance(agentSyncEvery)
	// A request the app decided is not shown again (the server keeps showing it here).
	got, err := firstAgentRequest(x.b)
	must(t, err)
	b, err := hex.DecodeString(got.ID)
	must(t, err)
	x.app.decidedAgents[logs.ID(b)] = true
	if again, err := firstAgentRequest(x.b); err != nil || again != nil {
		t.Fatalf("decided request shown: %+v %v", again, err)
	}
	// The server's listing fails, then the engine's listing after the server's.
	for _, n := range []int{1, 2} {
		calls := 0
		x.app.mu.Lock()
		orig := x.app.s.conn
		x.app.s.conn = &failingAgents{Conn: orig, fail: func() bool { calls++; return calls == n }}
		x.app.mu.Unlock()
		if _, err := firstAgentRequest(x.b); err == nil {
			t.Fatalf("listing %d: error ignored", n)
		}
		x.app.mu.Lock()
		x.app.s.conn = orig
		x.app.mu.Unlock()
	}
}

// TestAgentList (spec/23 AG-5): the account's agents with what they may ask for; the trash ends the machine first.
func TestAgentList(t *testing.T) {
	w, x := paired(t)
	if none, err := x.b.GetAgents(); err != nil || none == nil || len(none) != 0 {
		t.Fatalf("no agents: %v %v", none, err)
	}
	m := w.agentOf(t)
	id := m.Identity().ID()
	kid := m.Identity().Keys().Kid()
	w.phone.put(w.phone.personal(), logs.NewID(), &items.Plain{Type: items.TypeAgent, Title: "old",
		Agent: &items.AgentRecord{ID: items.ID{7}, Kid: kid[:], Expires: 1, Secrets: []items.AgentSecret{
			{Handle: "gone", Item: items.ID{9}, Hosts: []string{"a.example.org", "b.example.org"}, Plain: true, Window: 120},
			{Handle: "web", Hosts: []string{"web.example.org"}, Broker: &items.AgentBroker{Machine: items.ID{8}, Kid: kid[:],
				Role: "deploy"}}}}})
	_, err := x.b.SyncNow()
	must(t, err)
	got, err := x.b.GetAgents()
	must(t, err)
	if len(got) != 2 {
		t.Fatalf("agents %+v", got)
	}
	a, old := got[0], got[1]
	if a.Name != "claude-ci" || a.State != "active" || a.Fingerprint != m.Identity().Fingerprint() || a.ExpiresAt != "" ||
		a.Vault == "" || a.VaultID != w.phone.personal().String() || x.detail(a.Secrets[0].ItemID).Title != "forgejo token" ||
		!reflect.DeepEqual(a.Secrets, []AgentSecretView{{Handle: "forgejo", Secret: "forgejo token",
			Destination: "api.example.org", WindowSeconds: items.DefaultAgentWindow, ItemID: a.Secrets[0].ItemID,
			Allow: []AgentRule{{Methods: []string{"GET", "HEAD"}, Path: "/api/v1/repos/**"}}}}) {
		t.Fatalf("agent %+v", a)
	}
	if old.State != "revoked" || old.ExpiresAt != "1970-01-01T00:00:01Z" || !reflect.DeepEqual(old.Secrets, []AgentSecretView{
		{Handle: "gone", Destination: "a.example.org, b.example.org", Plain: true, WindowSeconds: 120,
			ItemID: itemID(key{vault: w.phone.personal(), item: logs.ID{9}}), Allow: []AgentRule{}},
		{Handle: "web", Secret: "deploy", Destination: "web.example.org", WindowSeconds: items.DefaultAgentWindow, BrokerID: logs.ID{8}.String(),
			Allow: []AgentRule{}}}) {
		t.Fatalf("old agent %+v", old)
	}
	// A machine the server still lists and whose record has ended.
	w.srv.RegisterAgent(logs.ID{7}, w.phone.d.Log().Account(), m.Identity().Keys().Bundle())
	if got, err = x.b.GetAgents(); err != nil || got[1].State != "expired" {
		t.Fatalf("expired agent: %+v %v", got, err)
	}

	// The server's list fails: nothing changes, and the user can try again (PX-21).
	for _, end := range []func(string) error{x.b.MoveToTrash, x.b.RevokeAgent} {
		w.net.failAt = w.net.calls + 1
		if err := end(a.ID); err == nil {
			t.Fatal("trashed while the machine goes on")
		}
	}
	w.net.failAt = 0
	w.net.down = errInjected
	if _, err := x.b.GetAgents(); err == nil {
		t.Fatal("a list without the server's machines")
	}
	w.net.down = nil
	if got, err = x.b.GetAgents(); err != nil || len(got) != 2 || got[0].State != "active" {
		t.Fatalf("after the failure: %+v %v", got, err)
	}
	must(t, x.b.RevokeAgent(a.ID))
	if _, ok := w.srv.Session(w.phone.d.Log().Account()).Machines()[id]; ok {
		t.Fatal("the machine is still registered")
	}
	if got, err = x.b.GetAgents(); err != nil || len(got) != 1 || got[0].Name != "old" {
		t.Fatalf("after the trash: %+v %v", got, err)
	}
	hidden := func(i ItemSummary) bool { return i.Title == "claude-ci" }
	if list, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}}); err != nil || slices.ContainsFunc(list, hidden) {
		t.Fatalf("a record in the trash is in the list: %+v %v", list, err)
	}
	// Back from the trash the record is listed, and the server refuses the agent all the same.
	must(t, x.b.RestoreItem(a.ID))
	if got, err = x.b.GetAgents(); err != nil || len(got) != 2 || got[0].State != "revoked" {
		t.Fatalf("restored: %+v %v", got, err)
	}
	if err := x.b.RevokeAgent(hexOf(w.phone.personal()) + ":" + hexOf(logs.NewID())); !errors.Is(err, CodeNotFound) {
		t.Fatalf("no such item: %v", err)
	}
	list, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}, Text: "forgejo"})
	must(t, err)
	all, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}})
	if err != nil || slices.ContainsFunc(all, hidden) {
		t.Fatalf("the list of items: %+v %v", all, err)
	}
	if o, err := x.b.GetOverview(); err != nil || o.AllCount != len(all) {
		t.Fatalf("overview %+v %v", o, err)
	}
	token := list[0].ID
	if err := x.b.RevokeAgent(token); !errors.Is(err, CodeInvalid) {
		t.Fatalf("no agent: %v", err)
	}
	must(t, x.b.MoveToTrash(token))
	if got, err = x.b.GetAgents(); err != nil || got[0].Secrets[0].Secret != "" {
		t.Fatalf("the secret is in the trash: %+v %v", got, err)
	}
	// The server refuses the agent already, and its record cannot be moved.
	w.net.failAt = w.net.calls + 2
	if err := x.b.RevokeAgent(a.ID); err == nil {
		t.Fatal("the record stays")
	}
	w.net.failAt = 0

	// The normal way of deleting an item ends the machine as well, and so does the deletion of a record that another
	// device moved to the trash without it.
	account := w.srv.Session(w.phone.d.Log().Account())
	must(t, x.b.MoveToTrash(old.ID))
	if _, ok := account.Machines()[logs.ID{7}]; ok {
		t.Fatal("the machine of a trashed record goes on")
	}
	w.srv.RegisterAgent(logs.ID{7}, w.phone.d.Log().Account(), m.Identity().Keys().Bundle())
	w.net.failAt = w.net.calls + 1
	if err := x.b.PurgeItem(old.ID); err == nil {
		t.Fatal("deleted while the machine goes on")
	}
	w.net.failAt = 0
	must(t, x.b.PurgeItem(old.ID))
	if _, ok := account.Machines()[logs.ID{7}]; ok {
		t.Fatal("the machine of a deleted record goes on")
	}
}

// TestOfflineAgents: without the server an agent is neither listed nor registered nor revoked, and nothing is exported.
func TestOfflineAgents(t *testing.T) {
	var c offlineConn
	_, list := c.ListMachines(t.Context())
	_, asking := c.ListMachineRequests(t.Context())
	_, export := c.ExportServerData(t.Context())
	for _, err := range []error{list, asking, export, c.RevokeMachine(t.Context(), logs.ID{1}), c.OpenMachineWindow(t.Context()),
		c.RegisterMachine(t.Context(), logs.ID{1}, nil), c.CompleteMachineRequest(t.Context(), logs.ID{1}, nil)} {
		if !errors.Is(err, devicelayer.ErrOffline) {
			t.Fatal(err)
		}
	}
}

// failingAgents fails ListAgentRequests when fail says so.
type failingAgents struct {
	Conn
	fail func() bool
}

func (f *failingAgents) ListAgentRequests(ctx context.Context) ([]sync.AgentListing, error) {
	if f.fail() {
		return nil, errors.New("listing failed")
	}
	return f.Conn.ListAgentRequests(ctx)
}

func hexOf(id logs.ID) string { return id.String() }

// The mobile surface (23 §5, OI-243): every open request that passed the checks, oldest first, and decisions by id
// and hash; another request under the shown id is CodeChanged, nothing is decided.
func TestMobileAgentRequests(t *testing.T) {
	w, x := paired(t)
	m := NewMobile(x.app)
	// Nothing listed: no sync, however long ago the last one was (a poll must not make the app sync).
	w.clock.advance(agentSyncEvery)
	before, err := x.b.GetSyncStatus()
	must(t, err)
	none, err := m.AgentRequests()
	must(t, err)
	if none.Open == nil || len(none.Open)+len(none.Refused) != 0 {
		t.Fatalf("no requests: %#v", none)
	}
	if after, err := x.b.GetSyncStatus(); err != nil || *after.LastSync != *before.LastSync {
		t.Fatalf("synced without a listed request: %v", err)
	}
	ag := w.agentOf(t)
	w.clock.advance(agentSyncEvery)
	r1 := w.ask(t, ag, "api.example.org")
	evil := w.ask(t, ag, "evil.example.org") // refused by the record (AG-9): only shown
	w.askFor(t, ag, agent.Params{Handle: "forgejo", Hosts: []string{"api.example.org"}, Mode: agent.ModePlain, Window: 60})
	r2 := w.askFor(t, ag, agent.Params{Handle: "forgejo", Hosts: []string{"api.example.org"}, Mode: agent.ModeProxy, Window: 60})
	rs, err := m.AgentRequests()
	must(t, err)
	agents, err := x.b.GetAgents()
	must(t, err)
	refused := AgentRefusal{AgentID: agents[0].ID, Agent: "claude-ci", Handle: "forgejo", Secret: agents[0].Secrets[0].Secret,
		Destination: "evil.example.org", Reason: "host", Purpose: evil.Purpose}
	plain := refused
	plain.Destination, plain.Reason, plain.Purpose = "api.example.org", "plain", ""
	if refused.Secret == "" || refused.Purpose == "" || !slices.Equal(rs.Refused, []AgentRefusal{refused, plain}) {
		t.Fatalf("refused %+v", rs.Refused)
	}
	wantCode(t, m.DecideAgent(evil.Request.String(), logs.Hash(evil.Hash()).String(), true), CodeUnknown)
	got := rs.Open
	if len(got) != 2 || got[0].ID != r1.Request.String() || got[1].ID != r2.Request.String() ||
		got[0].Confirm != r1.ConfirmCode() || got[1].Confirm != r2.ConfirmCode() || got[1].Purpose != "" {
		t.Fatalf("requests %+v", got)
	}
	if first, err := firstAgentRequest(x.b); err != nil || first == nil || first.Hash != got[0].Hash {
		t.Fatalf("the desktop dialog shows another first request: %+v %v", first, err)
	}
	zero := hex.EncodeToString(make([]byte, len(logs.Hash{})))
	for _, approve := range []bool{true, false} {
		wantCode(t, m.DecideAgent(got[0].ID, zero, approve), CodeChanged)
	}
	wantCode(t, m.DecideAgent("zz", got[0].Hash, true), CodeInvalid)
	if x.app.decidedAgents[r1.Request] {
		t.Fatal("a refused answer is remembered")
	}
	must(t, m.DecideAgent(got[0].ID, got[0].Hash, true))
	must(t, m.DecideAgent(got[1].ID, got[1].Hash, false))
	ready, env, err := w.srv.Session(ag.Identity().ID()).GetAgentDecision(w.ctx, r1.Request)
	must(t, err)
	if d, err := agent.OpenDecision(ag.Identity().Keys(), w.phone.d.Log(), r1, env); !ready || err != nil ||
		string(d.Value) != "tok-123-not-a-secret" {
		t.Fatalf("approval: %v", err)
	}
	ready, env, _ = w.srv.Session(ag.Identity().ID()).GetAgentDecision(w.ctx, r2.Request)
	if _, err := agent.OpenDecision(ag.Identity().Keys(), w.phone.d.Log(), r2, env); !ready || !errors.Is(err, agent.ErrDenied) {
		t.Fatalf("denial: %v", err)
	}
	if left, err := m.AgentRequests(); err != nil || len(left.Open) != 0 || len(left.Refused) != 2 {
		t.Fatalf("after the decisions: %+v %v", left, err)
	}
	must(t, x.b.Lock())
	_, err = m.AgentRequests()
	wantCode(t, err, CodeLocked)
	wantCode(t, m.DecideAgent(got[0].ID, got[0].Hash, true), CodeLocked)
}

// firstAgentRequest returns the first request GetAgentRequests lists (the one the desktop dialog shows), nil for none.
func firstAgentRequest(b *Bindings) (*AgentApproval, error) {
	vs, err := b.GetAgentRequests()
	if len(vs) == 0 {
		return nil, err
	}
	return &vs[0], err
}

// TestAgentNotification (17 §10): the host hears of every new request once, and when none is open any more or the lock ends the watch.
func TestAgentNotification(t *testing.T) {
	w, x := paired(t)
	var heard []bool
	x.app.cfg.OnAgentRequest = func(open bool) { heard = append(heard, open) }
	poll := func(want ...bool) {
		t.Helper()
		_, err := x.b.GetAgentRequests()
		must(t, err)
		if !slices.Equal(heard, want) {
			t.Fatalf("heard %v, want %v", heard, want)
		}
		heard = nil
	}
	poll()
	m := w.agentOf(t)
	w.ask(t, m, "api.example.org")
	w.clock.advance(agentSyncEvery)
	poll(true)
	poll()
	conn := x.app.s.conn
	x.app.s.conn = &failingAgents{conn, func() bool { return true }}
	if _, err := x.b.GetAgentRequests(); err == nil || len(heard) != 0 {
		t.Fatalf("%v, heard %v", err, heard) // unknown is not "none"
	}
	x.app.s.conn = conn
	must(t, x.b.Lock())
	_, err := x.b.GetAgentRequests()
	wantCode(t, err, CodeLocked)
	must(t, x.b.Unlock())
	poll(false, true)
	got, err := firstAgentRequest(x.b)
	must(t, err)
	must(t, x.b.AnswerAgentRequest(got.ID, got.Hash, "deny"))
	w.ask(t, m, "api.example.org")
	poll(true) // another request in place of the first
	got, err = firstAgentRequest(x.b)
	must(t, err)
	must(t, x.b.AnswerAgentRequest(got.ID, got.Hash, "deny"))
	poll(false)
	poll()
}
