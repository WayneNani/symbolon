package sync_test

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/WayneNani/symbolon/core/agent"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// agentRelay is an in-memory AgentService with the machine listing (spec/23 §3.1).
type agentRelay struct {
	list      []sync.AgentListing
	bundles   map[logs.ID]*crypto.Bundle
	decisions map[logs.ID][]byte
	listErr   error
	bundleErr error
	putErr    error
}

func (r *agentRelay) ListAgentRequests(context.Context) ([]sync.AgentListing, error) {
	return r.list, r.listErr
}

func (r *agentRelay) PutAgentDecision(_ context.Context, id logs.ID, env []byte) error {
	if r.putErr != nil {
		return r.putErr
	}
	r.decisions[id] = env
	return nil
}

func (r *agentRelay) AgentBundle(_ context.Context, m logs.ID) (*crypto.Bundle, error) {
	if r.bundleErr != nil {
		return nil, r.bundleErr
	}
	b, ok := r.bundles[m]
	if !ok {
		return nil, sync.ErrNotFound
	}
	return b, nil
}

// agentScene is alice with a secret item and an agent record in her personal vault, and the agent's keys.
type agentScene struct {
	w       *world
	x       *dev
	keys    *crypto.AuthorityKeys
	machine logs.ID
	secret  logs.ID
	relay   *agentRelay
	broker  *crypto.AuthorityKeys // a symbolon-broker machine (AG-17)
}

// brokerID is the broker's machine id; brokerKid is the machine listed with another key than the record pins.
var brokerID, brokerKid = logs.ID{0xb0}, logs.ID{0xb1}

func newAgentScene(t *testing.T) *agentScene {
	w := newWorld(t)
	x := w.create("alice")
	s := &agentScene{w: w, x: x, keys: crypto.GenerateAuthorityKeys(), machine: logs.ID{0xa6}, secret: logs.NewID(),
		broker: crypto.GenerateAuthorityKeys()}
	bkid := s.broker.Kid()
	x.write(s.secret, &items.Plain{Type: items.TypeAPIKey, Title: "forgejo token",
		Fields: []items.Field{{Kind: items.KindAPIKey, Value: "tok-123-not-a-secret"}}})
	pin := logs.NewID() // a value too short for the proxy (PX-12)
	x.write(pin, &items.Plain{Type: items.TypeAPIKey, Title: "card pin",
		Fields: []items.Field{{Kind: items.KindAPIKey, Value: "123456789012345"}}})
	otp := logs.NewID() // a TOTP item (AG-23): no fields, so it has no value to release
	x.write(otp, &items.Plain{Type: items.TypeTOTP, Title: "pypi otp", TOTP: agentTOTP})
	kid := s.keys.Kid()
	x.write(logs.NewID(), &items.Plain{Type: items.TypeAgent, Title: "claude-ci", Agent: &items.AgentRecord{
		ID: items.ID(s.machine), Kid: kid[:], Secrets: []items.AgentSecret{
			{Handle: "broker", Hosts: []string{"api.example.org"}, Window: 60,
				Broker: &items.AgentBroker{Machine: items.ID(brokerID), Kid: bkid[:], Role: "forgejo-ci"}},
			{Handle: "broker-gone", Hosts: []string{"api.example.org"},
				Broker: &items.AgentBroker{Machine: items.ID{0xbf}, Kid: bkid[:], Role: "forgejo-ci"}},
			{Handle: "broker-kid", Hosts: []string{"api.example.org"},
				Broker: &items.AgentBroker{Machine: items.ID(brokerKid), Kid: bkid[:], Role: "forgejo-ci"}},
			{Handle: "forgejo", Item: items.ID(s.secret), Hosts: []string{"api.example.org"}, Window: 120},
			{Handle: "gone", Item: items.ID{0xee}, Hosts: []string{"api.example.org"}},
			{Handle: "nofield", Item: items.ID(s.secret), Field: "otp", Hosts: []string{"api.example.org"}},
			{Handle: "otp", Item: items.ID(otp), Hosts: []string{"api.example.org"}, Plain: true, Window: 60, TOTP: true},
			{Handle: "otp-none", Item: items.ID(s.secret), Hosts: []string{"api.example.org"}, Plain: true, TOTP: true},
			{Handle: "pin", Item: items.ID(pin), Hosts: []string{"api.example.org"}, Plain: true},
		}}})
	s.relay = &agentRelay{bundles: map[logs.ID]*crypto.Bundle{s.machine: s.keys.Bundle(), brokerID: s.broker.Bundle(),
		brokerKid: s.keys.Bundle()},
		decisions: map[logs.ID][]byte{}}
	return s
}

// ask lets the agent store a request for a handle in mode proxy.
func (s *agentScene) ask(t *testing.T, handle string) *agent.Request {
	t.Helper()
	return s.askMode(t, handle, agent.ModeProxy)
}

// askMode lets the agent store a request for a handle in a mode.
func (s *agentScene) askMode(t *testing.T, handle, mode string) *agent.Request {
	t.Helper()
	r, err := agent.NewRequest(agent.Params{Account: s.x.d.Log().Account(), Agent: s.machine, Handle: handle,
		Hosts: []string{"api.example.org"}, Mode: mode, Window: 300, Purpose: "tag"}, s.w.clock)
	ok(t, err)
	s.relay.list = append(s.relay.list, sync.AgentListing{ID: r.Request, Machine: s.machine,
		Envelope: r.Seal(s.keys, s.x.d.Log().Epoch().Identity), Created: s.w.clock})
	return r
}

func (s *agentScene) views(t *testing.T) []sync.AgentRequestView {
	t.Helper()
	vs, err := s.x.e.AgentRequests(s.w.ctx, s.relay, s.x.d, []logs.ID{s.x.vault})
	ok(t, err)
	return vs
}

func TestAgentApproveAndDeny(t *testing.T) { // AG-9…AG-12
	s := newAgentScene(t)
	r := s.ask(t, "forgejo")
	vs := s.views(t)
	if len(vs) != 1 || vs[0].Err != nil || vs[0].Agent.Name != "claude-ci" || vs[0].Title != "forgejo token" ||
		vs[0].Granted != 120 || vs[0].Request.Purpose != "tag" {
		t.Fatalf("view: %v", vs[0].Err)
	}
	if fmt.Sprint(vs[0]) != crypto.Redacted || fmt.Sprintf("%#v", vs[0]) != crypto.Redacted {
		t.Fatal("a view prints its value")
	}
	v, err := s.x.e.DecideAgent(s.w.ctx, s.relay, s.x.d, []logs.ID{s.x.vault}, r.Request, r.Hash(), true)
	ok(t, err)
	if v.Request.Request != r.Request {
		t.Fatal("decided another request")
	}
	d, err := agent.OpenDecision(s.keys, s.x.d.Log(), r, s.relay.decisions[r.Request])
	ok(t, err)
	if string(d.Value) != "tok-123-not-a-secret" || d.Window != 120 || d.Approver != s.x.d.Authority() {
		t.Fatal("decision content")
	}
	r2 := s.ask(t, "forgejo")
	_, err = s.x.e.DecideAgent(s.w.ctx, s.relay, s.x.d, []logs.ID{s.x.vault}, r2.Request, r2.Hash(), false)
	ok(t, err)
	if _, err := agent.OpenDecision(s.keys, s.x.d.Log(), r2, s.relay.decisions[r2.Request]); !errors.Is(err,
		agent.ErrDenied) {
		t.Fatalf("denial: %v", err)
	}
}

// A compromised agent identity seals two requests under one request id; the server lists the first while the human
// looks at it and the second when the device decides. The device decides only the request it showed (AG-10).
func TestAgentSwappedEnvelope(t *testing.T) { // AG-10, AG-11
	s := newAgentScene(t)
	shown := s.ask(t, "forgejo")
	vs := s.views(t)
	if vs[0].Err != nil || vs[0].Request.Hash() != shown.Hash() {
		t.Fatal("first listing")
	}
	other, err := agent.NewRequest(agent.Params{Account: s.x.d.Log().Account(), Agent: s.machine, Handle: "forgejo",
		Hosts: []string{"api.example.org"}, Mode: agent.ModeProxy, Window: 3600, Purpose: "tag"}, s.w.clock)
	ok(t, err)
	other.Request = shown.Request
	s.relay.list = []sync.AgentListing{{ID: shown.Request, Machine: s.machine,
		Envelope: other.Seal(s.keys, s.x.d.Log().Epoch().Identity), Created: s.w.clock}}
	if s.views(t)[0].Err != nil {
		t.Fatal("the swapped request passes AG-9 on its own")
	}
	for _, approve := range []bool{true, false} {
		_, err = s.x.e.DecideAgent(s.w.ctx, s.relay, s.x.d, []logs.ID{s.x.vault}, shown.Request, shown.Hash(), approve)
		want(t, err, sync.ErrAgentChanged)
	}
	if len(s.relay.decisions) != 0 {
		t.Fatal("decided a request the human did not see")
	}
	_, err = s.x.e.DecideAgent(s.w.ctx, s.relay, s.x.d, []logs.ID{s.x.vault}, shown.Request, other.Hash(), true)
	ok(t, err)
}

func TestAgentRefusals(t *testing.T) { // AG-6, AG-9
	s := newAgentScene(t)
	s.ask(t, "forgejo")
	s.ask(t, "gone")
	s.ask(t, "nofield")
	s.ask(t, "unknown-handle")
	s.relay.list = append(s.relay.list,
		sync.AgentListing{ID: logs.NewID(), Machine: logs.ID{1}, Envelope: []byte("x")},
		sync.AgentListing{ID: logs.NewID(), Machine: s.machine, Envelope: []byte("garbage")})
	vs := s.views(t)
	wantErrs := []error{nil, agent.ErrSecretItem, agent.ErrSecretItem, agent.ErrNotAllowed, agent.ErrNoRecord,
		crypto.ErrMalformed}
	for i, e := range wantErrs {
		if !errors.Is(vs[i].Err, e) {
			t.Errorf("view %d: %v, want %v", i, vs[i].Err, e)
		}
		if shown := vs[i].Refused != nil; shown != (e == agent.ErrNotAllowed) || shown && (vs[i].Request != nil || vs[i].Refused.Handle != "unknown-handle") {
			t.Errorf("view %d: refused %v", i, vs[i].Refused)
		}
	}
	// A refused request is not decided.
	_, err := s.x.e.DecideAgent(s.w.ctx, s.relay, s.x.d, []logs.ID{s.x.vault}, vs[1].Server.ID, logs.Hash{}, true)
	want(t, err, agent.ErrSecretItem)
	_, err = s.x.e.DecideAgent(s.w.ctx, s.relay, s.x.d, []logs.ID{s.x.vault}, logs.NewID(), logs.Hash{}, true)
	want(t, err, sync.ErrNotFound)
	if len(s.relay.decisions) != 0 {
		t.Fatal("decided a refused request")
	}

	// The server serves another bundle for the machine (AG-9: the record's kid).
	s.relay.bundles[s.machine] = crypto.GenerateAuthorityKeys().Bundle()
	want(t, s.views(t)[0].Err, agent.ErrKid)
	s.relay.bundleErr = errors.New("down")
	if err := s.views(t)[0].Err; err == nil || err.Error() != "down" {
		t.Fatalf("bundle error: %v", err)
	}
}

func TestAgentTransportFailures(t *testing.T) {
	s := newAgentScene(t)
	r := s.ask(t, "forgejo")
	s.relay.putErr = errors.New("put")
	if _, err := s.x.e.DecideAgent(s.w.ctx, s.relay, s.x.d, []logs.ID{s.x.vault}, r.Request, r.Hash(), true); err == nil ||
		err.Error() != "put" {
		t.Fatalf("put: %v", err)
	}
	s.relay.listErr = errors.New("list")
	if _, err := s.x.e.AgentRequests(s.w.ctx, s.relay, s.x.d, nil); err == nil {
		t.Fatal("list error ignored")
	}
	if _, err := s.x.e.DecideAgent(s.w.ctx, s.relay, s.x.d, nil, r.Request, r.Hash(), true); err == nil || err.Error() != "list" {
		t.Fatalf("list error on decide: %v", err)
	}
	// After a restart the engine holds no blobs until it syncs: the records cannot be read.
	s.relay.listErr = nil
	s.x.reopen()
	_, err := s.x.e.AgentRequests(s.w.ctx, s.relay, s.x.d, []logs.ID{s.x.vault})
	want(t, err, sync.ErrMissing)
	_, err = s.x.e.AgentHints(s.w.ctx, s.x.d, []logs.ID{s.x.vault})
	want(t, err, sync.ErrMissing)
}

// In a shared vault another writer can rewrite the secret's item (title, value): the device refuses the request
// until the item's current revision is the owner's own again (AG-9, AG-10).
func TestAgentSecretByOtherWriter(t *testing.T) {
	f := newFam(t)
	a, bob := f.a, f.join(t, "bob")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleWrite, bob)
	bob.mustRead(t, v, 1)
	keys, machine, secret := crypto.GenerateAuthorityKeys(), logs.ID{0xa7}, logs.NewID()
	token := func(title, value string) *items.Plain {
		return &items.Plain{Type: items.TypeAPIKey, Title: title, Fields: []items.Field{{Kind: items.KindAPIKey,
			Value: value}}}
	}
	a.writeIn(v, secret, token("staging token", "tok-123-not-a-secret"))
	kid := keys.Kid()
	a.writeIn(v, logs.NewID(), &items.Plain{Type: items.TypeAgent, Title: "claude-ci", Agent: &items.AgentRecord{
		ID: items.ID(machine), Kid: kid[:], Secrets: []items.AgentSecret{
			{Handle: "forgejo", Item: items.ID(secret), Hosts: []string{"api.example.org"}}}}})
	relay := &agentRelay{bundles: map[logs.ID]*crypto.Bundle{machine: keys.Bundle()}, decisions: map[logs.ID][]byte{}}
	r, err := agent.NewRequest(agent.Params{Account: acct(a), Agent: machine, Handle: "forgejo",
		Hosts: []string{"api.example.org"}, Mode: agent.ModeProxy, Window: 60}, f.w.clock)
	ok(t, err)
	relay.list = []sync.AgentListing{{ID: r.Request, Machine: machine,
		Envelope: r.Seal(keys, a.d.Log().Epoch().Identity)}}
	views := func() []sync.AgentRequestView {
		t.Helper()
		a.mustRead(t, v, 3)
		vs, err := a.e.AgentRequests(f.w.ctx, relay, a.d, []logs.ID{v})
		ok(t, err)
		return vs
	}
	if vs := views(); vs[0].Err != nil || vs[0].Title != "staging token" {
		t.Fatalf("own item: %v", vs[0].Err)
	}
	bob.mustRead(t, v, 3)
	bob.writeIn(v, secret, token("staging token", "bobs-token"))
	vs := views()
	want(t, vs[0].Err, agent.ErrSecretAuthor)
	_, err = a.e.DecideAgent(f.w.ctx, relay, a.d, []logs.ID{v}, r.Request, r.Hash(), true)
	want(t, err, agent.ErrSecretAuthor)
	if len(relay.decisions) != 0 {
		t.Fatal("released a value another account wrote")
	}
	// Her revision with bob's content, which she only took over (04 IT-18).
	taken := token("staging token", "bobs-token")
	taken.Unchecked = true
	a.writeIn(v, secret, taken)
	want(t, views()[0].Err, agent.ErrSecretAuthor)
	// The owner saves the item again: her revision, her value.
	a.writeIn(v, secret, token("staging token", "tok-456-not-a-secret"))
	if vs := views(); vs[0].Err != nil {
		t.Fatalf("own item again: %v", vs[0].Err)
	}
}

// A value shorter than agent.MinProxyValue is refused for the proxy before the human is asked, and released in plain
// mode where the record allows it (PX-12, OI-244).
func TestAgentShortValue(t *testing.T) {
	s := newAgentScene(t)
	r := s.ask(t, "pin")
	p := s.askMode(t, "pin", agent.ModePlain)
	vs := s.views(t)
	want(t, vs[0].Err, agent.ErrShortValue)
	if vs[1].Err != nil {
		t.Fatalf("plain mode: %v", vs[1].Err)
	}
	_, err := s.x.e.DecideAgent(s.w.ctx, s.relay, s.x.d, []logs.ID{s.x.vault}, r.Request, r.Hash(), true)
	want(t, err, agent.ErrShortValue)
	_, err = s.x.e.DecideAgent(s.w.ctx, s.relay, s.x.d, []logs.ID{s.x.vault}, p.Request, p.Hash(), true)
	ok(t, err)
	if len(s.relay.decisions) != 1 {
		t.Fatal("decided the proxy request")
	}
}

// A request the server lists again after this device decided it is refused without a second dialog, also after a
// restart, until AG-9 refuses it as stale anyway (07 CS-20, OI-240).
func TestAgentDecidedOnce(t *testing.T) {
	s := newAgentScene(t)
	r := s.ask(t, "forgejo")
	_, err := s.x.e.DecideAgent(s.w.ctx, s.relay, s.x.d, []logs.ID{s.x.vault}, r.Request, r.Hash(), true)
	ok(t, err)
	delete(s.relay.decisions, r.Request) // the server forgets the decision and lists the request again
	want(t, s.views(t)[0].Err, sync.ErrAgentDecided)
	for _, approve := range []bool{true, false} {
		_, err = s.x.e.DecideAgent(s.w.ctx, s.relay, s.x.d, []logs.ID{s.x.vault}, r.Request, r.Hash(), approve)
		want(t, err, sync.ErrAgentDecided)
	}
	s.x.reopen()
	_, err = s.x.e.LoadKeyring(s.w.ctx, s.x.d)
	ok(t, err)
	_, err = s.x.e.Sync(s.w.ctx)
	ok(t, err)
	want(t, s.views(t)[0].Err, sync.ErrAgentDecided)
	if len(s.relay.decisions) != 0 {
		t.Fatal("decided twice")
	}
	// Up to created + MaxAge the id is kept; after that AG-9 refuses the request as stale.
	s.w.clock = r.Created + agent.MaxAge
	want(t, s.views(t)[0].Err, sync.ErrAgentDecided)
	s.w.clock++
	want(t, s.views(t)[0].Err, agent.ErrStale)
	// A failed store keeps nothing: the request can be decided when the server takes the decision.
	s.w.clock = r.Created
	r2 := s.ask(t, "forgejo")
	s.relay.putErr = errors.New("put")
	_, err = s.x.e.DecideAgent(s.w.ctx, s.relay, s.x.d, []logs.ID{s.x.vault}, r2.Request, r2.Hash(), true)
	if err == nil || err.Error() != "put" {
		t.Fatalf("put: %v", err)
	}
	s.relay.putErr = nil
	if err := s.views(t)[1].Err; err != nil {
		t.Fatalf("after a failed put: %v", err)
	}
	_, err = s.x.e.DecideAgent(s.w.ctx, s.relay, s.x.d, []logs.ID{s.x.vault}, r2.Request, r2.Hash(), true)
	ok(t, err)
}

func TestAgentBroker(t *testing.T) { // AG-17, AG-18
	s := newAgentScene(t)
	r := s.ask(t, "broker")
	vs := s.views(t)
	if len(vs) != 1 || vs[0].Err != nil || vs[0].Title != "forgejo-ci" || vs[0].Granted != 60 {
		t.Fatalf("view: %v", vs[0].Err)
	}
	_, err := s.x.e.DecideAgent(s.w.ctx, s.relay, s.x.d, []logs.ID{s.x.vault}, r.Request, r.Hash(), true)
	ok(t, err)
	d, err := agent.OpenDecision(s.keys, s.x.d.Log(), r, s.relay.decisions[r.Request])
	ok(t, err)
	if len(d.Value) != 0 || d.Window != 60 {
		t.Fatal("decision content")
	}
	id, _, err := agent.BrokerOf(s.x.d.Log(), r, d)
	ok(t, err)
	g, _, err := agent.OpenGrant(s.broker, id, s.x.d.Log(), s.machine, r.Request, d.Grant, s.w.clock)
	ok(t, err)
	if g.Role != "forgejo-ci" || g.Until != s.w.clock+60 {
		t.Fatalf("grant: %+v", g)
	}
	// A denial of a broker secret carries no grant.
	r2 := s.ask(t, "broker")
	_, err = s.x.e.DecideAgent(s.w.ctx, s.relay, s.x.d, []logs.ID{s.x.vault}, r2.Request, r2.Hash(), false)
	ok(t, err)
	if _, err := agent.OpenDecision(s.keys, s.x.d.Log(), r2, s.relay.decisions[r2.Request]); !errors.Is(err,
		agent.ErrDenied) {
		t.Fatalf("denial: %v", err)
	}
}

func TestAgentBrokerRefusals(t *testing.T) { // AG-17
	s := newAgentScene(t)
	s.ask(t, "broker-gone")
	s.ask(t, "broker-kid")
	vs := s.views(t)
	if len(vs) != 2 {
		t.Fatalf("%d views", len(vs))
	}
	want(t, vs[0].Err, sync.ErrNotFound)
	want(t, vs[1].Err, agent.ErrBroker)
}

// agentTOTP is the TOTP configuration of the scene's login (the key of the RFC 6238 SHA-256 vectors).
var agentTOTP = &items.TOTP{Secret: []byte("12345678901234567890123456789012"), Algorithm: items.TOTPSHA256, Digits: 8}

// A TOTP secret releases the code of the device's clock, never the key (AG-23, AG-24): the current period's code
// with the rest of the period as the window, or the next period's when fewer than agent.TOTPMinRest seconds are left.
func TestAgentTOTP(t *testing.T) {
	s := newAgentScene(t)
	code := func(at uint64) string {
		c, err := crypto.TOTP(crypto.Secret(agentTOTP.Secret), agentTOTP.Algorithm, agentTOTP.Digits, 30, at)
		ok(t, err)
		return c
	}
	for _, tc := range []struct {
		clock  uint64 // the device's clock at the decision; 1_000_000 is 10 s into a 30-second period
		code   string
		window uint64
	}{
		{1_000_000, code(1_000_000), 20},
		{1_000_000 + 10, code(1_000_000), 10},
		{1_000_000 + 11, code(1_000_000 + 20), 39},
		{1_000_000 - 10, code(1_000_000 - 10), 30},
	} {
		s.w.clock = 1_000_000
		r := s.askMode(t, "otp", agent.ModePlain)
		vs := s.views(t)
		v := vs[len(vs)-1]
		if v.Err != nil || v.Title != "pypi otp" || v.Granted != 60 || !v.Secret.TOTP {
			t.Fatalf("view: %v", v.Err)
		}
		s.w.clock = tc.clock
		_, err := s.x.e.DecideAgent(s.w.ctx, s.relay, s.x.d, []logs.ID{s.x.vault}, r.Request, r.Hash(), true)
		ok(t, err)
		d, err := agent.OpenDecision(s.keys, s.x.d.Log(), r, s.relay.decisions[r.Request])
		ok(t, err)
		if string(d.Value) != tc.code || !d.TOTP || d.Window != tc.window || d.At != tc.clock {
			t.Errorf("clock %d: window %d", tc.clock, d.Window)
		}
	}
	// A denial carries no code.
	s.w.clock = 1_000_000
	r := s.askMode(t, "otp", agent.ModePlain)
	_, err := s.x.e.DecideAgent(s.w.ctx, s.relay, s.x.d, []logs.ID{s.x.vault}, r.Request, r.Hash(), false)
	ok(t, err)
	if d, err := agent.OpenDecision(s.keys, s.x.d.Log(), r, s.relay.decisions[r.Request]); !errors.Is(err,
		agent.ErrDenied) || len(d.Value) != 0 || d.TOTP {
		t.Fatalf("denial: %v", err)
	}
}

// A TOTP secret is refused before the human is asked in mode proxy (AG-23) and for an item without a TOTP
// configuration (AG-9).
func TestAgentTOTPRefusals(t *testing.T) {
	s := newAgentScene(t)
	proxy := s.ask(t, "otp")
	s.askMode(t, "otp-none", agent.ModePlain)
	vs := s.views(t)
	want(t, vs[0].Err, agent.ErrTOTPMode)
	want(t, vs[1].Err, agent.ErrSecretItem)
	_, err := s.x.e.DecideAgent(s.w.ctx, s.relay, s.x.d, []logs.ID{s.x.vault}, proxy.Request, proxy.Hash(), true)
	want(t, err, agent.ErrTOTPMode)
	if len(s.relay.decisions) != 0 {
		t.Fatal("decided a refused request")
	}
}
