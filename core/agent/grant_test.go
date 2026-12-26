package agent

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

// brokerWorld adds a broker machine and a broker-backed secret to a world.
type brokerWorld struct {
	*world
	broker   *crypto.AuthorityKeys
	brokerID logs.ID
	secret   items.AgentSecret
}

func newBrokerWorld(t *testing.T) *brokerWorld {
	t.Helper()
	w := newWorld(t)
	bk := crypto.GenerateAuthorityKeys()
	kid := bk.Kid()
	b := &brokerWorld{world: w, broker: bk, brokerID: logs.ID{0xb0}}
	b.secret = items.AgentSecret{Handle: "forgejo", Hosts: []string{"api.example.org"}, Window: 120,
		Allow:  []items.AgentRule{{Methods: []string{"GET"}, Path: "/api/v1/**"}},
		Broker: &items.AgentBroker{Machine: items.ID(b.brokerID), Kid: kid[:], Role: "forgejo-ci"}}
	return b
}

// approve runs the device side for a broker secret and the agent's check of the decision.
func (b *brokerWorld) approve(t *testing.T, r *Request, now uint64) *Decision {
	t.Helper()
	env, err := DecideBroker(b.d.Identity(), b.agent.Bundle(), b.broker.Bundle(), r, b.secret, b.d.Authority(), now)
	if err != nil {
		t.Fatal(err)
	}
	d, err := OpenDecision(b.agent, b.owner, r, env)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestBrokerFlow(t *testing.T) { // AG-17, AG-18, AG-19, BR-40, BR-42
	b := newBrokerWorld(t)
	r := b.request(t)
	d := b.approve(t, r, t0+5)
	if len(d.Value) != 0 || d.Window != 120 || len(d.Allow) != 1 {
		t.Fatalf("decision: window %d", d.Window)
	}
	id, kid, err := BrokerOf(b.owner, r, d)
	if err != nil || id != b.brokerID || kid != b.broker.Kid() {
		t.Fatalf("BrokerOf: %v", err)
	}
	g, ab, err := OpenGrant(b.broker, b.brokerID, b.owner, r.Agent, r.Request, d.Grant, t0+6)
	if err != nil {
		t.Fatal(err)
	}
	if g.Role != "forgejo-ci" || g.Handle != "forgejo" || g.Host != "api.example.org" || g.Mode != ModeProxy ||
		g.Until != t0+125 || g.At != t0+5 || g.Approver != b.d.Authority() || ab.Kid() != b.agent.Kid() ||
		len(g.Allow) != 1 {
		t.Fatalf("grant: %+v", g)
	}
	tenv, err := SealToken(b.broker, ab, g, []byte(testValue), t0+100)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := OpenToken(b.agent, b.broker.Bundle(), id, r, d, tenv)
	if err != nil {
		t.Fatal(err)
	}
	if string(tok.Value) != testValue || tok.Expires != t0+100 {
		t.Fatal("token changed")
	}
	if fmt.Sprint(*tok) != crypto.Redacted || fmt.Sprintf("%#v", *tok) != crypto.Redacted {
		t.Fatal("token prints its value")
	}
	// The token is bound to its request: it does not open for another one.
	r2 := b.request(t)
	if _, err := OpenToken(b.agent, b.broker.Bundle(), id, r2, d, tenv); !errors.Is(err, crypto.ErrWrongContext) {
		t.Fatalf("other request: %v", err)
	}
	// The value path refuses a broker secret, and the broker path a secret without a broker.
	if _, err := Decide(b.d.Identity(), b.agent.Bundle(), r, b.secret, true, []byte(testValue), b.d.Authority(),
		t0); !errors.Is(err, ErrNotBroker) {
		t.Fatalf("Decide with broker: %v", err)
	}
	if _, err := Decide(b.d.Identity(), b.agent.Bundle(), r, b.secret, false, nil, b.d.Authority(), t0); err != nil {
		t.Fatalf("deny with broker: %v", err)
	}
	plain, _ := b.record.Secret("forgejo")
	if _, err := DecideBroker(b.d.Identity(), b.agent.Bundle(), b.broker.Bundle(), r, plain, b.d.Authority(),
		t0); !errors.Is(err, ErrNotBroker) {
		t.Fatalf("DecideBroker without broker: %v", err)
	}
	if _, err := DecideBroker(b.d.Identity(), b.agent.Bundle(), b.agent.Bundle(), r, b.secret, b.d.Authority(),
		t0); !errors.Is(err, ErrBroker) {
		t.Fatalf("DecideBroker with another bundle: %v", err)
	}
}

func TestLargestGrantFits(t *testing.T) { // AG-18
	b := newBrokerWorld(t)
	b.secret.Allow = nil
	for i := range items.MaxAgentRules {
		b.secret.Allow = append(b.secret.Allow, items.AgentRule{Methods: items.AgentMethods,
			Path: fmt.Sprintf("/%02d", i) + strings.Repeat("a", items.MaxAgentPath-3)})
	}
	p := b.params()
	p.Handle, p.Host = strings.Repeat("h", items.MaxAgentHandle), strings.Repeat("a", 63)+"."+strings.Repeat("b", 63)+
		"."+strings.Repeat("c", 63)+"."+strings.Repeat("d", 57)+":65535"
	b.secret.Handle, b.secret.Hosts = p.Handle, []string{p.Host}
	b.secret.Broker.Role = strings.Repeat("r", items.MaxAgentHandle)
	r, err := NewRequest(p, t0)
	if err != nil {
		t.Fatal(err)
	}
	d := b.approve(t, r, t0)
	if _, _, err := OpenGrant(b.broker, b.brokerID, b.owner, r.Agent, r.Request, d.Grant, t0); err != nil {
		t.Fatal(err)
	}
	if len(d.Grant) > MaxGrant {
		t.Fatalf("grant envelope %d > %d", len(d.Grant), MaxGrant)
	}
	g, _, _ := OpenGrant(b.broker, b.brokerID, b.owner, r.Agent, r.Request, d.Grant, t0)
	if n := len(must(cbor.Marshal(g))); n >= GrantPayload {
		t.Fatalf("grant %d bytes", n)
	}
	if _, err := SealToken(b.broker, b.agent.Bundle(), g, make([]byte, MaxToken), t0+1); err != nil {
		t.Fatal(err)
	}
}

// sealGrant signcrypts an arbitrary grant payload to the broker from the account identity under the request's ids.
func (b *brokerWorld) sealGrant(r *Request, payload []byte) []byte {
	return must(crypto.SCSeal(b.d.Identity(), b.broker.Bundle(), brokerCtxBytes(opGrant, r.Account, r.Agent,
		r.Request, b.brokerID), pad(payload, GrantPayload)))
}

func TestOpenGrantRejects(t *testing.T) { // BR-40
	b := newBrokerWorld(t)
	r := b.request(t)
	ok := Grant{V: Version, Account: r.Account, Agent: r.Agent, Request: r.Request, Broker: b.brokerID,
		Bundle: b.agent.Bundle().Bytes(), Role: "forgejo-ci", Handle: "forgejo", Host: "api.example.org", Mode: ModeProxy,
		Approver: b.d.Authority(), At: t0, Until: t0 + 300}
	mod := func(f func(*Grant)) []byte {
		g := ok
		f(&g)
		return must(cbor.Marshal(&g))
	}
	open := func(env []byte, now uint64) error {
		_, _, err := OpenGrant(b.broker, b.brokerID, b.owner, r.Agent, r.Request, env, now)
		return err
	}
	if err := open(b.sealGrant(r, mod(func(*Grant) {})), t0); err != nil {
		t.Fatalf("valid: %v", err)
	}
	// Window edges: issued up to MaxAhead before the device's time, until one second before Until; a window of
	// exactly MaxAgentWindow.
	if err := open(b.sealGrant(r, mod(func(*Grant) {})), t0-MaxAhead); err != nil {
		t.Fatalf("device ahead by MaxAhead: %v", err)
	}
	if err := open(b.sealGrant(r, mod(func(*Grant) {})), t0+299); err != nil {
		t.Fatalf("last second: %v", err)
	}
	if err := open(b.sealGrant(r, mod(func(g *Grant) { g.Until = t0 + items.MaxAgentWindow })), t0); err != nil {
		t.Fatalf("longest window: %v", err)
	}
	cases := map[string]struct {
		payload []byte
		now     uint64
		err     error
	}{
		"after the end":    {mod(func(*Grant) {}), t0 + 301, ErrStale},
		"not cbor":         {[]byte{0xff}, t0, ErrMalformed},
		"version":          {mod(func(g *Grant) { g.V = 2 }), t0, ErrMalformed},
		"account":          {mod(func(g *Grant) { g.Account = logs.ID{1} }), t0, ErrMalformed},
		"agent":            {mod(func(g *Grant) { g.Agent = logs.ID{1} }), t0, ErrMalformed},
		"request":          {mod(func(g *Grant) { g.Request = logs.ID{1} }), t0, ErrMalformed},
		"broker":           {mod(func(g *Grant) { g.Broker = logs.ID{1} }), t0, ErrMalformed},
		"bundle":           {mod(func(g *Grant) { g.Bundle = []byte{1} }), t0, ErrMalformed},
		"role":             {mod(func(g *Grant) { g.Role = "Bad" }), t0, ErrMalformed},
		"handle":           {mod(func(g *Grant) { g.Handle = "" }), t0, ErrMalformed},
		"host":             {mod(func(g *Grant) { g.Host = "api.example.org:443" }), t0, ErrMalformed},
		"mode":             {mod(func(g *Grant) { g.Mode = "x" }), t0, ErrMalformed},
		"rules":            {mod(func(g *Grant) { g.Allow = []items.AgentRule{{Path: "/"}} }), t0, ErrMalformed},
		"empty window":     {mod(func(g *Grant) { g.Until = t0 }), t0, ErrMalformed},
		"negative window":  {mod(func(g *Grant) { g.Until = t0 - 1 }), t0 - 2, ErrMalformed},
		"window too long":  {mod(func(g *Grant) { g.Until = t0 + items.MaxAgentWindow + 1 }), t0, ErrMalformed},
		"from the future":  {mod(func(*Grant) {}), t0 - MaxAhead - 1, ErrStale},
		"over":             {mod(func(*Grant) {}), t0 + 300, ErrStale},
		"unknown approver": {mod(func(g *Grant) { g.Approver = logs.ID{9} }), t0, ErrApprover},
		"recovery code":    {mod(func(g *Grant) { g.Approver = b.reco }), t0, ErrApprover},
	}
	reasons := map[string]string{"not cbor": ": encoding", "empty window": ": empty window",
		"negative window": ": empty window", "window too long": ": window too long"}
	for name, tc := range cases {
		err := open(b.sealGrant(r, tc.payload), tc.now)
		if !errors.Is(err, tc.err) || !strings.HasSuffix(err.Error(), reasons[name]) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Padding, and envelopes from another key or for another broker id.
	if err := open(must(crypto.SCSeal(b.d.Identity(), b.broker.Bundle(), brokerCtxBytes(opGrant, r.Account, r.Agent,
		r.Request, b.brokerID), mod(func(*Grant) {}))), t0); !errors.Is(err, ErrMalformed) ||
		!strings.HasSuffix(err.Error(), ": padding") {
		t.Errorf("unpadded: %v", err)
	}
	forged := must(crypto.SCSeal(crypto.GenerateAuthorityKeys(), b.broker.Bundle(), brokerCtxBytes(opGrant, r.Account,
		r.Agent, r.Request, b.brokerID), pad(mod(func(*Grant) {}), GrantPayload)))
	if err := open(forged, t0); !errors.Is(err, crypto.ErrWrongSender) {
		t.Errorf("forged: %v", err)
	}
	if _, _, err := OpenGrant(b.broker, logs.ID{1}, b.owner, r.Agent, r.Request, b.sealGrant(r, mod(func(*Grant) {})),
		t0); !errors.Is(err, crypto.ErrWrongContext) {
		t.Errorf("other broker id: %v", err)
	}
}

func TestBrokerOfRejects(t *testing.T) { // AG-19
	b := newBrokerWorld(t)
	r := b.request(t)
	d := b.approve(t, r, t0)
	reasons := map[string]string{"not an envelope": ": header", "other sender": ": sender", "ctx not cbor": ": ctx encoding",
		"token ctx": ": ctx", "other request": ": ctx"}
	for name, g := range map[string][]byte{
		"not an envelope": {0xff},
		"other sender": must(crypto.SCSeal(crypto.GenerateAuthorityKeys(), b.broker.Bundle(), brokerCtxBytes(opGrant,
			r.Account, r.Agent, r.Request, b.brokerID), []byte("x"))),
		"ctx not cbor": must(crypto.SCSeal(b.d.Identity(), b.broker.Bundle(), []byte{0xff}, []byte("x"))),
		"token ctx": must(crypto.SCSeal(b.d.Identity(), b.broker.Bundle(), brokerCtxBytes(opToken, r.Account, r.Agent,
			r.Request, b.brokerID), []byte("x"))),
		"other request": must(crypto.SCSeal(b.d.Identity(), b.broker.Bundle(), brokerCtxBytes(opGrant, r.Account,
			r.Agent, logs.ID{1}, b.brokerID), []byte("x"))),
	} {
		dd := *d
		dd.Grant = g
		if _, _, err := BrokerOf(b.owner, r, &dd); !errors.Is(err, ErrGrant) || !strings.HasSuffix(err.Error(), reasons[name]) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// sealTokenRaw signcrypts an arbitrary token payload from the broker for r.
func (b *brokerWorld) sealTokenRaw(r *Request, payload []byte, size int) []byte {
	return must(crypto.SCSeal(b.broker, b.agent.Bundle(), brokerCtxBytes(opToken, r.Account, r.Agent, r.Request,
		b.brokerID), pad(payload, size)))
}

func TestOpenTokenRejects(t *testing.T) { // AG-19
	b := newBrokerWorld(t)
	r := b.request(t)
	d := &Decision{At: t0}
	ok := Token{V: Version, Value: []byte(testValue), Expires: t0 + 1}
	mod := func(f func(*Token)) []byte {
		x := ok
		f(&x)
		return must(cbor.Marshal(&x))
	}
	open := func(req *Request, env []byte) error {
		_, err := OpenToken(b.agent, b.broker.Bundle(), b.brokerID, req, d, env)
		return err
	}
	if err := open(r, b.sealTokenRaw(r, mod(func(*Token) {}), TokenPayload)); err != nil {
		t.Fatalf("valid: %v", err)
	}
	if err := open(r, b.sealTokenRaw(r, mod(func(x *Token) { x.Value = make([]byte, MaxToken) }), TokenPayload)); err != nil {
		t.Fatalf("largest: %v", err)
	}
	plain := *r
	plain.Mode = ModePlain
	if err := open(&plain, b.sealTokenRaw(&plain, mod(func(x *Token) { x.Value = []byte("v") }), TokenPayload)); err != nil {
		t.Fatalf("short value in plain mode: %v", err)
	}
	cases := map[string]struct {
		payload []byte
		size    int
		err     error
	}{
		"not cbor":  {[]byte{0xff}, TokenPayload, ErrMalformed},
		"unpadded":  {mod(func(*Token) {}), 0, ErrMalformed},
		"version":   {mod(func(x *Token) { x.V = 2 }), TokenPayload, ErrMalformed},
		"no value":  {mod(func(x *Token) { x.Value = nil }), TokenPayload, ErrMalformed},
		"too large": {mod(func(x *Token) { x.Value = make([]byte, MaxToken+1) }), TokenPayload, ErrMalformed},
		"short":     {mod(func(x *Token) { x.Value = make([]byte, MinProxyValue-1) }), TokenPayload, ErrShortValue},
		"expired":   {mod(func(x *Token) { x.Expires = t0 }), TokenPayload, ErrGrant},
		"no expiry": {mod(func(x *Token) { x.Expires = 0 }), TokenPayload, ErrGrant},
	}
	for name, tc := range cases {
		var env []byte
		if tc.size == 0 {
			env = must(crypto.SCSeal(b.broker, b.agent.Bundle(), brokerCtxBytes(opToken, r.Account, r.Agent, r.Request,
				b.brokerID), tc.payload))
		} else {
			env = b.sealTokenRaw(r, tc.payload, tc.size)
		}
		reason := map[string]string{"not cbor": ": encoding", "unpadded": ": padding"}[name]
		if err := open(r, env); !errors.Is(err, tc.err) || !strings.HasSuffix(err.Error(), reason) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A token from another key than the broker's.
	if _, err := OpenToken(b.agent, b.agent.Bundle(), b.brokerID, r, d, b.sealTokenRaw(r, mod(func(*Token) {}),
		TokenPayload)); !errors.Is(err, crypto.ErrWrongSender) {
		t.Fatalf("other sender: %v", err)
	}
	g := &Grant{Account: r.Account, Agent: r.Agent, Request: r.Request, Broker: b.brokerID}
	for name, v := range map[string][]byte{"empty": nil, "too large": make([]byte, MaxToken+1)} {
		if _, err := SealToken(b.broker, b.agent.Bundle(), g, v, t0); !errors.Is(err, ErrInvalid) {
			t.Errorf("SealToken %s: %v", name, err)
		}
	}
}

func TestDecisionWithGrant(t *testing.T) { // AG-12, AG-17
	b := newBrokerWorld(t)
	r := b.request(t)
	ok := Decision{V: Version, HintKey: testHintKey, Decision: Approve, Grant: []byte("g"), Window: 300, Approver: b.d.Authority(), At: t0}
	mod := func(f func(*Decision)) []byte {
		d := ok
		f(&d)
		return must(cbor.Marshal(&d))
	}
	if _, err := OpenDecision(b.agent, b.owner, r, b.sealDecision(r, mod(func(*Decision) {}))); err != nil {
		t.Fatalf("valid: %v", err)
	}
	if _, err := OpenDecision(b.agent, b.owner, r, b.sealDecision(r, mod(func(d *Decision) {
		d.Grant = make([]byte, MaxGrant)
	}))); err != nil {
		t.Fatalf("largest grant: %v", err)
	}
	for name, p := range map[string][]byte{
		"grant and value": mod(func(d *Decision) { d.Value = []byte(testValue) }),
		"grant too large": mod(func(d *Decision) { d.Grant = make([]byte, MaxGrant+1) }),
		"deny with grant": mod(func(d *Decision) { d.Decision, d.Window = Deny, 0 }),
	} {
		if _, err := OpenDecision(b.agent, b.owner, r, b.sealDecision(r, p)); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestCheckBroker(t *testing.T) {
	b := newBrokerWorld(t)
	if err := CheckBroker(b.secret, b.broker.Bundle()); err != nil {
		t.Fatal(err)
	}
	if err := CheckBroker(b.secret, b.agent.Bundle()); !errors.Is(err, ErrBroker) {
		t.Fatal(err)
	}
	if err := CheckBroker(items.AgentSecret{}, b.broker.Bundle()); !errors.Is(err, ErrNotBroker) {
		t.Fatal(err)
	}
}

func TestRedeemBodies(t *testing.T) { // BR-39, AG-19
	ok := Redemption{V: Version, Agent: logs.ID{1}, Request: logs.ID{2}, Grant: []byte("g")}
	got, err := DecodeRedemption(ok.Encode())
	if err != nil || got.Agent != ok.Agent || got.Request != ok.Request || string(got.Grant) != "g" {
		t.Fatalf("redemption: %v", err)
	}
	big := ok
	big.Grant = make([]byte, MaxGrant)
	if _, err := DecodeRedemption(big.Encode()); err != nil {
		t.Fatalf("largest grant: %v", err)
	}
	mod := func(f func(*Redemption)) []byte {
		x := ok
		f(&x)
		return x.Encode()
	}
	// A body of exactly MaxRedeem bytes is decoded (and refused for its grant), one more byte is refused unread.
	exact := sized(t, func(n int) []byte { x := ok; x.Grant = make([]byte, n); return x.Encode() })
	if _, err := DecodeRedemption(exact); !errors.Is(err, ErrMalformed) || strings.HasSuffix(err.Error(), "too large") {
		t.Fatalf("exact size: %v", err)
	}
	for name, b := range map[string][]byte{
		"too large":  make([]byte, MaxRedeem+1),
		"not cbor":   {0xff},
		"version":    mod(func(x *Redemption) { x.V = 2 }),
		"no grant":   mod(func(x *Redemption) { x.Grant = nil }),
		"long grant": mod(func(x *Redemption) { x.Grant = make([]byte, MaxGrant+1) }),
	} {
		reason := map[string]string{"too large": ": too large", "not cbor": ": encoding"}[name]
		if _, err := DecodeRedemption(b); !errors.Is(err, ErrMalformed) || !strings.HasSuffix(err.Error(), reason) {
			t.Errorf("redemption %s: %v", name, err)
		}
	}
	a := Redeemed{V: Version, Bundle: []byte("b"), Token: []byte("t")}
	if got, err := DecodeRedeemed(a.Encode()); err != nil || string(got.Bundle) != "b" || string(got.Token) != "t" {
		t.Fatalf("redeemed: %v", err)
	}
	a2 := a
	a2.V = 2
	large := func(n int) []byte { x := a; x.Token = make([]byte, n); return x.Encode() }
	exactA := sized(t, large)
	if _, err := DecodeRedeemed(exactA); err != nil {
		t.Fatalf("exact size: %v", err)
	}
	over := append([]byte{}, exactA...)
	for len(over) <= MaxRedeem {
		over = large(len(over) - 20)
	}
	for name, b := range map[string][]byte{"too large": over, "not cbor": {0xff}, "version": a2.Encode()} {
		reason := map[string]string{"too large": ": too large", "not cbor": ": encoding"}[name]
		if _, err := DecodeRedeemed(b); !errors.Is(err, ErrMalformed) || !strings.HasSuffix(err.Error(), reason) {
			t.Errorf("redeemed %s: %v", name, err)
		}
	}
}

// sized returns enc(n) for the n whose encoding is exactly MaxRedeem bytes long.
func sized(t *testing.T, enc func(n int) []byte) []byte {
	t.Helper()
	for n := MaxRedeem - 64; n < MaxRedeem; n++ {
		if b := enc(n); len(b) == MaxRedeem {
			return b
		}
	}
	t.Fatal("no size fits")
	return nil
}
