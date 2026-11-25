package harness_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/agent"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/agentclient"
	"github.com/WayneNani/symbolon/internal/agentproxy"
	"github.com/WayneNani/symbolon/testing/harness/agentworld"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// AI agents (spec/23, M16): the server forges, replays and redirects requests and decisions; the agent process asks
// for what it was not allowed; the proxy refuses what is not configured and logs nothing secret.

// agentScene: alice's device, an agent registered for "forgejo" at api.example.org (proxy mode, window 120 s) and the
// agent's asker whose sleep lets the device decide.
type agentScene struct {
	w     *agentworld.World
	a     *agentworld.Agent
	asker *agentclient.Asker
	human func()
}

func newAgentScene(t *testing.T) *agentScene {
	t.Helper()
	w := agentworld.New(t)
	a := w.NewAgent()
	sec := w.Secret("forgejo token", "tok-123")
	a.Register("claude-ci", items.AgentSecret{Handle: "forgejo", Item: items.ID(sec), Hosts: []string{"api.example.org"},
		Window: 120})
	s := &agentScene{w: w, a: a}
	now := func() time.Time { return time.Unix(int64(w.Clock), 0) }
	s.asker = agentclient.New(a.Machine, now, func(context.Context, time.Duration) error {
		w.Clock += 2
		if s.human != nil {
			s.human()
			s.human = nil
		}
		return nil
	}, 0)
	return s
}

func forgejo() agent.Params {
	return agent.Params{Handle: "forgejo", Host: "api.example.org", Mode: agent.ModeProxy, Window: 300}
}

// decisionSwap is the agent's machine session at a server that answers GetAgentDecision with another envelope.
type decisionSwap struct {
	*memserver.Session
	env func(id logs.ID) []byte
}

func (d decisionSwap) GetAgentDecision(_ context.Context, id logs.ID) (bool, []byte, error) {
	return true, d.env(id), nil
}

// TestRule_AG_ServerForgesApproval (23 AGG1, AGG3; M16 Q1, S4): a decision the server signs with its own key, or
// with an identity it made up, is refused by the agent; so is a request the server makes up in the agent's name:
// the device refuses it before the human sees it.
func TestRule_AG_ServerForgesApproval(t *testing.T) {
	s := newAgentScene(t)
	srvKey := crypto.GenerateAuthorityKeys()
	forged := decisionSwap{Session: s.a.Session(), env: func(id logs.ID) []byte {
		// The server cannot know request_hash without the request: it guesses the ctx with a zero hash.
		ctx, _ := cbor.Marshal(map[string]any{"op": "agent-decision", "account": s.w.Account(), "agent": s.a.ID(),
			"request": id, "request_hash": logs.Hash{}})
		payload, _ := cbor.Marshal(agent.Decision{V: 1, Decision: agent.Approve, Value: []byte("server value"),
			Window: 60, Approver: s.w.Device.Authority(), At: 1})
		env, _ := crypto.SCSeal(srvKey, s.a.Machine.Identity().Keys().Bundle(), ctx, payload)
		return env
	}}
	_, d, err := s.asker.Ask(s.w.Ctx, forged, forgejo(), time.Minute)
	if err == nil || d != nil {
		t.Fatalf("forged decision accepted: %v", err)
	}

	// A request the server makes up for the agent's machine id, signed with its own key.
	r, err := agent.NewRequest(agent.Params{Account: s.w.Account(), Agent: s.a.ID(), Handle: "forgejo",
		Host: "api.example.org", Mode: agent.ModeProxy, Window: 60, Purpose: "routine check"}, s.w.Clock)
	if err != nil {
		t.Fatal(err)
	}
	relay := &injected{Session: s.w.Session(), extra: []sync.AgentListing{{ID: r.Request, Machine: s.a.ID(),
		Envelope: r.Seal(srvKey, s.w.Device.Log().Epoch().Identity)}}}
	vs, err := s.w.Eng.AgentRequests(s.w.Ctx, relay, s.w.Device, []logs.ID{s.w.Vault})
	if err != nil {
		t.Fatal(err)
	}
	last := vs[len(vs)-1] // the agent's own request of the first part is still open
	if last.Server.ID != r.Request || !errors.Is(last.Err, crypto.ErrWrongSender) {
		t.Fatalf("forged request: %v", last.Err)
	}
	if _, err := s.w.Eng.DecideAgent(s.w.Ctx, relay, s.w.Device, []logs.ID{s.w.Vault}, r.Request, r.Hash(),
		true); !errors.Is(err,
		crypto.ErrWrongSender) {
		t.Fatalf("forged request decided: %v", err)
	}
}

// injected is the owner's session at a server that lists extra requests and serves other agent bundles.
type injected struct {
	*memserver.Session
	extra  []sync.AgentListing
	bundle *crypto.Bundle
}

func (i *injected) ListAgentRequests(ctx context.Context) ([]sync.AgentListing, error) {
	l, err := i.Session.ListAgentRequests(ctx)
	return append(l, i.extra...), err
}

func (i *injected) AgentBundle(ctx context.Context, m logs.ID) (*crypto.Bundle, error) {
	if i.bundle != nil {
		return i.bundle, nil
	}
	return i.Session.AgentBundle(ctx, m)
}

// TestRule_AG_ReplayedApproval (23 AGG2; M16 Q1 injective, S1, S3): the server answers a new request with the
// decision of an earlier approved one (same handle and host): the agent refuses it, the earlier value is not used
// again. A request replayed to the device after its window is refused as stale.
func TestRule_AG_ReplayedApproval(t *testing.T) {
	s := newAgentScene(t)
	var first []byte
	s.human = func() { s.w.DecideAll(true) }
	tap := &tapping{Session: s.a.Session(), seen: func(b []byte) { first = b }}
	if _, _, err := s.asker.Ask(s.w.Ctx, tap, forgejo(), time.Minute); err != nil {
		t.Fatal(err)
	}
	replay := decisionSwap{Session: s.a.Session(), env: func(logs.ID) []byte { return first }}
	if _, _, err := s.asker.Ask(s.w.Ctx, replay, forgejo(), time.Minute); !errors.Is(err, crypto.ErrWrongContext) {
		t.Fatalf("replayed decision: %v", err)
	}

	// The server keeps a request and shows it again eleven minutes later.
	var kept sync.AgentListing
	s.human = func() {
		l, _ := s.w.Session().ListAgentRequests(s.w.Ctx)
		kept = l[0]
	}
	_, _, _ = s.asker.Ask(s.w.Ctx, s.a.Session(), forgejo(), 3*time.Second)
	s.w.Clock += 11 * 60
	relay := &injected{Session: s.w.Session(), extra: []sync.AgentListing{kept}}
	vs, err := s.w.Eng.AgentRequests(s.w.Ctx, relay, s.w.Device, []logs.ID{s.w.Vault})
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(vs[len(vs)-1].Err, agent.ErrStale) {
		t.Fatalf("stale request: %v", vs[len(vs)-1].Err)
	}
}

// tapping records the decision envelope the agent receives.
type tapping struct {
	*memserver.Session
	seen func([]byte)
}

func (t *tapping) GetAgentDecision(ctx context.Context, id logs.ID) (bool, []byte, error) {
	ok, b, err := t.Session.GetAgentDecision(ctx, id)
	if ok {
		t.seen(b)
	}
	return ok, b, err
}

// TestRule_AG_OtherSecretOrDestination (23 AG-9; M16 Q2): the agent process asks for a handle the record does not
// list, for a host the secret does not allow, or for plain mode where only the proxy may use the value: the device
// refuses before the human is asked and nothing is released; the agent times out.
func TestRule_AG_OtherSecretOrDestination(t *testing.T) {
	for name, tc := range map[string]struct {
		p   agent.Params
		err error
	}{
		"other handle": {agent.Params{Handle: "aws", Host: "api.example.org", Mode: agent.ModeProxy, Window: 60},
			agent.ErrNotAllowed},
		"other host": {agent.Params{Handle: "forgejo", Host: "evil.example.org", Mode: agent.ModeProxy, Window: 60},
			agent.ErrNotAllowed},
		"plain mode": {agent.Params{Handle: "forgejo", Host: "api.example.org", Mode: agent.ModePlain, Window: 60},
			agent.ErrNotAllowed},
	} {
		s := newAgentScene(t)
		var refused error
		s.human = func() {
			vs := s.w.Views()
			refused = vs[0].Err
			if n := s.w.DecideAll(true); n != 0 {
				t.Errorf("%s: decided", name)
			}
		}
		if _, _, err := s.asker.Ask(s.w.Ctx, s.a.Session(), tc.p, 4*time.Second); !errors.Is(err, agentclient.ErrTimeout) {
			t.Errorf("%s: %v", name, err)
		}
		if !errors.Is(refused, tc.err) {
			t.Errorf("%s: refused with %v", name, refused)
		}
	}
}

// TestRule_AG_BundleSubstitution (23 AG-9; M16 S2): the server lists its own bundle for the agent's machine id, so
// that the device would seal the value to it: the record's kid refuses it.
func TestRule_AG_BundleSubstitution(t *testing.T) {
	s := newAgentScene(t)
	srvKey := crypto.GenerateAuthorityKeys()
	relay := &injected{Session: s.w.Session(), bundle: srvKey.Bundle()}
	s.human = func() {
		vs, err := s.w.Eng.AgentRequests(s.w.Ctx, relay, s.w.Device, []logs.ID{s.w.Vault})
		if err != nil || len(vs) != 1 || !errors.Is(vs[0].Err, agent.ErrKid) {
			t.Errorf("substituted bundle: %v %v", vs, err)
		}
	}
	if _, _, err := s.asker.Ask(s.w.Ctx, s.a.Session(), forgejo(), 4*time.Second); !errors.Is(err, agentclient.ErrTimeout) {
		t.Fatalf("ask: %v", err)
	}
}

// TestRule_AG_SwappedEnvelope (23 AG-10, AG-11; M16 Q5, S5): a compromised agent identity seals two requests under one
// request id: the first for the proxy-only secret, the second for another allowed secret in plain mode with the
// longest window. The server lists the first while the human reads the dialog and the second when the device
// decides: the device refuses to decide anything but the request it showed (sync.ErrAgentChanged), nothing is
// released, and the shown request is still decided once the server lists it again.
func TestRule_AG_SwappedEnvelope(t *testing.T) {
	w := agentworld.New(t)
	a := w.NewAgent()
	tok := w.Secret("forgejo token", "tok-123")
	root := w.Secret("deploy key", "root-456")
	a.Register("claude-ci", // handles in ascending order
		items.AgentSecret{Handle: "deploy", Item: items.ID(root), Hosts: []string{"api.example.org"}, Plain: true,
			Window: 3600},
		items.AgentSecret{Handle: "forgejo", Item: items.ID(tok), Hosts: []string{"api.example.org"}, Window: 60})
	keys := a.Machine.Identity().Keys()
	identity := w.Device.Log().Epoch().Identity
	seal := func(p agent.Params, id logs.ID) (*agent.Request, sync.AgentListing) {
		p.Account, p.Agent = w.Account(), a.ID()
		r, err := agent.NewRequest(p, w.Clock)
		if err != nil {
			t.Fatal(err)
		}
		if id != (logs.ID{}) {
			r.Request = id
		}
		return r, sync.AgentListing{ID: r.Request, Machine: a.ID(), Envelope: r.Seal(keys, identity)}
	}
	shown, e1 := seal(forgejo(), logs.ID{})
	swapped, e2 := seal(agent.Params{Handle: "deploy", Host: "api.example.org", Mode: agent.ModePlain, Window: 3600},
		shown.Request)
	relay := &listing{Session: w.Session(), list: []sync.AgentListing{e1}}
	vs, err := w.Eng.AgentRequests(w.Ctx, relay, w.Device, []logs.ID{w.Vault})
	if err != nil || len(vs) != 1 || vs[0].Err != nil || vs[0].Title != "forgejo token" {
		t.Fatalf("shown request: %v %v", vs, err)
	}
	relay.list = []sync.AgentListing{e2}
	for _, approve := range []bool{true, false} {
		if _, err := w.Eng.DecideAgent(w.Ctx, relay, w.Device, []logs.ID{w.Vault}, shown.Request, vs[0].Request.Hash(),
			approve); !errors.Is(err, sync.ErrAgentChanged) {
			t.Fatalf("swapped envelope decided: %v", err)
		}
	}
	if relay.put != 0 {
		t.Fatal("a decision was stored")
	}
	if swapped.Hash() == shown.Hash() {
		t.Fatal("the two requests are the same")
	}
	relay.list = []sync.AgentListing{e1}
	if _, err := w.Eng.DecideAgent(w.Ctx, relay, w.Device, []logs.ID{w.Vault}, shown.Request, shown.Hash(),
		false); err != nil || relay.put != 1 {
		t.Fatalf("shown request: %v", err)
	}
}

// listing is the owner's session at a server that lists exactly the given requests and counts stored decisions.
type listing struct {
	*memserver.Session
	list []sync.AgentListing
	put  int
}

func (l *listing) ListAgentRequests(context.Context) ([]sync.AgentListing, error) { return l.list, nil }

func (l *listing) PutAgentDecision(context.Context, logs.ID, []byte) error {
	l.put++
	return nil
}

// proxyScene runs the proxy handler over the scene's asker with a fake API.
func proxyScene(t *testing.T, s *agentScene, api http.RoundTripper, logbuf *bytes.Buffer) *agentproxy.Proxy {
	t.Helper()
	p, err := agentproxy.New(agentproxy.Config{Token: "tkn", Upstream: api,
		Logger:  slog.New(slog.NewJSONHandler(logbuf, nil)),
		Secrets: []agentproxy.Secret{{Handle: "forgejo", Hosts: []string{"api.example.org"}, Headers: []string{"Authorization"}}},
		Ask: func(ctx context.Context, p agent.Params, timeout time.Duration) (*agent.Decision, error) {
			_, d, err := s.asker.Ask(ctx, s.a.Session(), p, timeout)
			return d, err
		}})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// echoAPI answers with the Authorization header it received (an API that reflects the credential, 23 L2).
type echoAPI struct{ calls int }

func (e *echoAPI) RoundTrip(r *http.Request) (*http.Response, error) {
	e.calls++
	return &http.Response{StatusCode: 200, Header: http.Header{"X-Seen": {r.Header.Get("Authorization")}},
		Body: io.NopCloser(strings.NewReader("seen " + r.Header.Get("Authorization")))}, nil
}

func proxyGet(p http.Handler, target, auth string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", target, nil)
	r.Header.Set("Proxy-Authorization", "Basic YWdlbnQ6dGtu") // agent:tkn
	if auth != "" {
		r.Header.Set("Authorization", auth)
	}
	w := httptest.NewRecorder()
	p.ServeHTTP(w, r)
	return w
}

// TestRule_PX_DenyByDefault (23 PX-3, PX-4, AGG4): a host the proxy is not configured for, and a placeholder in a
// place it is not allowed, are refused without a request to the server or the API.
func TestRule_PX_DenyByDefault(t *testing.T) {
	s := newAgentScene(t)
	api, logbuf := &echoAPI{}, &bytes.Buffer{}
	p := proxyScene(t, s, api, logbuf)
	ph := agentproxy.Placeholder("forgejo")
	for name, w := range map[string]*httptest.ResponseRecorder{
		"other host":   proxyGet(p, "http://evil.example.org/", "token "+ph),
		"in the query": proxyGet(p, "http://api.example.org/?k="+ph, ""),
		"https":        proxyGet(p, "https://api.example.org/", "token "+ph),
	} {
		if w.Code < 400 {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	if api.calls != 0 || len(s.w.Views()) != 0 {
		t.Fatal("a refused request reached the API or the server")
	}
}

// TestRule_PX_PlaceholderNotInLogs (23 PX-8, PX-9, AGG5): an approved request reaches the API with the value; the
// agent sees the API's echo only as the placeholder; the log holds neither the value nor the placeholder.
func TestRule_PX_PlaceholderNotInLogs(t *testing.T) {
	s := newAgentScene(t)
	api, logbuf := &echoAPI{}, &bytes.Buffer{}
	p := proxyScene(t, s, api, logbuf)
	s.human = func() { s.w.DecideAll(true) }
	w := proxyGet(p, "http://api.example.org/user", "token "+agentproxy.Placeholder("forgejo"))
	if w.Code != 200 || api.calls != 1 {
		t.Fatalf("status %d, %d calls", w.Code, api.calls)
	}
	if strings.Contains(w.Body.String(), "tok-123") || strings.Contains(w.Header().Get("X-Seen"), "tok-123") {
		t.Fatalf("the value reached the agent: %q %q", w.Body.String(), w.Header().Get("X-Seen"))
	}
	if l := logbuf.String(); strings.Contains(l, "tok-123") || strings.Contains(l, "symbolon://") || strings.Contains(l, "/user") {
		t.Fatalf("log: %s", l)
	}
}

// basicEchoAPI reflects the Authorization header and the bare base64 credentials of a Basic value as JSON (as
// httpbin-like APIs and error pages do).
type basicEchoAPI struct{}

func (basicEchoAPI) RoundTrip(r *http.Request) (*http.Response, error) {
	auth := r.Header.Get("Authorization")
	body, _ := json.Marshal(map[string]string{"authorization": auth, "credentials": strings.TrimPrefix(auth, "Basic ")})
	return &http.Response{StatusCode: 200, Header: http.Header{"X-Seen": {auth}},
		Body: io.NopCloser(bytes.NewReader(body))}, nil
}

// TestRule_PX_BasicEchoRedacted (23 PX-8, L2): the value goes into Basic credentials; the API reflects the header and
// the bare base64 credentials in JSON: the agent sees only the base64 of its own placeholder credentials.
func TestRule_PX_BasicEchoRedacted(t *testing.T) {
	s := newAgentScene(t)
	p := proxyScene(t, s, basicEchoAPI{}, &bytes.Buffer{})
	s.human = func() { s.w.DecideAll(true) }
	b64 := base64.StdEncoding.EncodeToString
	mine := b64([]byte("git:" + agentproxy.Placeholder("forgejo")))
	w := proxyGet(p, "http://api.example.org/", "Basic "+mine)
	if w.Code != 200 {
		t.Fatalf("status %d", w.Code)
	}
	leaked := b64([]byte("git:tok-123"))
	if strings.Contains(w.Body.String(), leaked) || strings.Contains(w.Header().Get("X-Seen"), leaked) {
		t.Fatalf("the encoded value reached the agent: %q %q", w.Body.String(), w.Header().Get("X-Seen"))
	}
	if w.Header().Get("X-Seen") != "Basic "+mine || !strings.Contains(w.Body.String(), `"credentials":"`+mine+`"`) {
		t.Fatalf("echo not in the agent's form: %q %q", w.Body.String(), w.Header().Get("X-Seen"))
	}
}
