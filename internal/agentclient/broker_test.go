package agentclient_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/agent"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/internal/agentclient"
	"github.com/WayneNani/symbolon/testing/harness/agentworld"
)

// fakeBroker opens grants with a broker machine's keys and the owner log, and seals a token (BR-40, BR-42).
type fakeBroker struct {
	w       *agentworld.World
	b       *agentworld.Agent
	value   string
	expires uint64 // 0: the grant's end
	err     error
	bundle  []byte // replaces the broker's bundle
	calls   int
}

func (f *fakeBroker) Redeem(_ context.Context, r *agent.Redemption) (*agent.Redeemed, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	keys := f.b.Machine.Identity().Keys()
	g, ab, err := agent.OpenGrant(keys, f.b.ID(), f.w.Device.Log(), r.Agent, r.Request, r.Grant, f.w.Clock)
	if err != nil {
		return nil, err
	}
	exp := f.expires
	if exp == 0 {
		exp = g.Until
	}
	tok, err := agent.SealToken(keys, ab, g, []byte(f.value), exp)
	if err != nil {
		return nil, err
	}
	b := f.bundle
	if b == nil {
		b = keys.Bundle().Bytes()
	}
	return &agent.Redeemed{V: agent.Version, Bundle: b, Token: tok}, nil
}

// brokerScene registers a secret with a broker (AG-17) for the scene's agent.
func brokerScene(t *testing.T) (*scene, *fakeBroker) {
	s := newScene(t)
	b := s.w.NewAgent() // the broker is a machine of the account too
	kid := b.Machine.Identity().Keys().Kid()
	s.a.Register("claude-ci", items.AgentSecret{Handle: "forgejo", Hosts: []string{"api.example.org"}, Window: 120,
		Broker: &items.AgentBroker{Machine: items.ID(b.ID()), Kid: kid[:], Role: "forgejo-ci"}})
	f := &fakeBroker{w: s.w, b: b, value: "short-lived-token-0123456789"}
	s.asker.WithBroker(f)
	s.onSleep = func() { s.w.DecideAll(true) }
	return s, f
}

func TestAskBroker(t *testing.T) { // AG-17…AG-19
	s, f := brokerScene(t)
	_, d, err := s.asker.Ask(s.w.Ctx, s.a.Session(), params(), time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}
	if string(d.Value) != f.value || len(d.Grant) != 0 || d.Window != 120 {
		t.Fatalf("decision: window %d", d.Window)
	}
	// A token that ends before the window cuts the window to the seconds it has left at the agent's clock.
	f.expires = s.w.Clock + 30 // the clock advances by 2 per poll: about 28 s are left
	_, d, err = s.asker.Ask(s.w.Ctx, s.a.Session(), params(), time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}
	if d.Window != f.expires-s.w.Clock {
		t.Fatalf("window %d, want %d", d.Window, f.expires-s.w.Clock)
	}
}

func TestAskBrokerFailures(t *testing.T) { // AG-19
	boom := errors.New("boom")
	cases := map[string]struct {
		mod  func(s *scene, f *fakeBroker)
		want error
	}{
		"redeem error":  {func(_ *scene, f *fakeBroker) { f.err = boom }, boom},
		"garbage":       {func(_ *scene, f *fakeBroker) { f.bundle = []byte("garbage") }, agentclient.ErrRedeem},
		"other bundle":  {func(_ *scene, f *fakeBroker) { f.bundle = crypto.GenerateAuthorityKeys().Bundle().Bytes() }, agent.ErrBroker},
		"short token":   {func(_ *scene, f *fakeBroker) { f.value = "short" }, agent.ErrShortValue}, // PX-12
		"expired token": {func(_ *scene, f *fakeBroker) { f.expires = 1 }, agent.ErrGrant},
		"over at the agent": {func(s *scene, f *fakeBroker) {
			s.onSleep = func() { // the token ends between the decision and the agent's clock now
				s.w.DecideAll(true)
				f.expires = s.w.Clock + 1
				s.w.Clock += 5
			}
		}, agent.ErrGrant},
		"ends now": {func(s *scene, f *fakeBroker) {
			s.onSleep = func() { // the token ends exactly at the agent's clock when it is redeemed
				s.w.DecideAll(true)
				f.expires = s.w.Clock + 3
				s.w.Clock += 3
			}
		}, agent.ErrGrant},
		"no broker": {func(s *scene, _ *fakeBroker) { s.asker.WithBroker(nil) }, agentclient.ErrNoBroker},
	}
	for name, c := range cases {
		s, f := brokerScene(t)
		c.mod(s, f)
		if _, _, err := s.asker.Ask(s.w.Ctx, s.a.Session(), params(), time.Minute, nil); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestBrokerClient(t *testing.T) { // BR-39
	ans := agent.Redeemed{V: agent.Version, Bundle: []byte("b"), Token: []byte("t")}
	var status int
	var body []byte
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ok" { // where a followed redirect would lead: a valid answer
			_, _ = w.Write(ans.Encode())
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != agent.RedeemPath || r.Header.Get("Content-Type") != agent.RedeemType {
			w.WriteHeader(http.StatusTeapot)
			return
		}
		if _, err := agent.DecodeRedemption(readBody(r)); err != nil {
			w.WriteHeader(http.StatusTeapot)
			return
		}
		w.Header().Set("Location", "/ok") // followed only if the client followed redirects
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	roots := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	c, err := agentclient.NewBrokerClient(srv.URL+"/", roots)
	if err != nil {
		t.Fatal(err)
	}
	red := &agent.Redemption{V: agent.Version, Grant: []byte("g")}
	status, body = http.StatusOK, ans.Encode()
	got, err := c.Redeem(t.Context(), red)
	if err != nil || string(got.Token) != "t" {
		t.Fatalf("redeem: %v", err)
	}
	for name, sb := range map[string]struct {
		status int
		body   []byte
	}{
		"status":    {http.StatusForbidden, ans.Encode()},
		"redirect":  {http.StatusFound, nil},
		"garbage":   {http.StatusOK, []byte{0xff}},
		"too large": {http.StatusOK, make([]byte, agent.MaxRedeem+1)},
	} {
		status, body = sb.status, sb.body
		if _, err := c.Redeem(t.Context(), red); !errors.Is(err, agentclient.ErrRedeem) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A broker that restarted around the approval says so; any other refusal is named by its status only.
	for text, restarted := range map[string]bool{`{"error":"restarted"}`: true, `{"error":"unauthorized"}`: false,
		"restarted": false, "": false} {
		status, body = http.StatusUnauthorized, []byte(text)
		_, err := c.Redeem(t.Context(), red)
		if !errors.Is(err, agentclient.ErrRedeem) || errors.Is(err, agentclient.ErrBrokerRestarted) != restarted ||
			strings.Contains(err.Error(), "status 401") == restarted {
			t.Errorf("%q: %v", text, err)
		}
	}
	// Unreachable, and a context that is over before the request is built.
	srv.Close()
	if _, err := c.Redeem(t.Context(), red); !errors.Is(err, agentclient.ErrRedeem) {
		t.Errorf("unreachable: %v", err)
	}
	//nolint:staticcheck // SA1012: a nil context makes the request fail to build
	if _, err := c.Redeem(nil, red); !errors.Is(err, agentclient.ErrRedeem) {
		t.Errorf("nil context: %v", err)
	}
	for _, u := range []string{"://", "ftp://broker.example.org", "http://broker.example.org", "ws://broker.example.org",
		"ws://127.0.0.1:1", "ftp://127.0.0.1:1",
		"https://broker.example.org/?q", "https://broker.example.org/#f", "https://u@broker.example.org"} {
		if _, err := agentclient.NewBrokerClient(u, nil); !errors.Is(err, agentclient.ErrRedeem) {
			t.Errorf("%s: %v", u, err)
		}
	}
	for _, u := range []string{"https://broker.example.org", "http://127.0.0.1:1", "http://[::1]:1"} {
		if _, err := agentclient.NewBrokerClient(u, nil); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
}

func readBody(r *http.Request) []byte {
	b, _ := io.ReadAll(r.Body)
	return b
}
