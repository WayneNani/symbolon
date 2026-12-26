package agent

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

const t0 = 1700000000

// world is an owner account with one device (and a recovery-code set) and one registered agent.
type world struct {
	d      *account.Device
	owner  *logs.AccountLog
	agent  *crypto.AuthorityKeys
	id     logs.ID // the agent's machine id
	record *items.AgentRecord
	reco   logs.ID // a recovery authority (not a device)
}

func newWorld(t *testing.T) *world {
	t.Helper()
	d, _, err := account.Create(account.Options{Platform: bytes.Repeat([]byte{7}, 32), Storage: logs.StorageHardware,
		Name: "x", Now: func() uint64 { return t0 }})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.AddRecoveryCodes(); err != nil {
		t.Fatal(err)
	}
	var reco logs.ID
	for _, a := range d.Log().Authorities() {
		if a.Kind == logs.AuthorityRecovery {
			reco = a.ID
		}
	}
	ak := crypto.GenerateAuthorityKeys()
	kid := ak.Kid()
	w := &world{d: d, owner: d.Log(), agent: ak, id: logs.ID{0xa6}, reco: reco}
	w.record = &items.AgentRecord{ID: items.ID(w.id), Kid: kid[:], Secrets: []items.AgentSecret{
		{Handle: "forgejo", Item: items.ID{1}, Hosts: []string{"api.example.org"}, Window: 120},
		{Handle: "pypi", Item: items.ID{2}, Hosts: []string{"upload.example.org"}, Plain: true},
	}}
	return w
}

// testValue is a released value long enough for mode proxy (PX-12).
const testValue = "tok-000-not-a-secret"

func (w *world) params() Params {
	return Params{Account: w.owner.Account(), Agent: w.id, Handle: "forgejo", Hosts: []string{"api.example.org"}, Mode: ModeProxy,
		Window: 300, Purpose: "push the release tag"}
}

func (w *world) request(t *testing.T) *Request {
	t.Helper()
	r, err := NewRequest(w.params(), t0)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (w *world) identity() *crypto.Bundle { return w.owner.Epoch().Identity }

// open is the device side of a request envelope under the request's own ids.
func (w *world) open(r *Request, env []byte) (*Request, error) {
	return OpenRequest(w.d.Identity(), w.agent.Bundle(), r.Account, r.Agent, r.Request, env)
}

func TestFlow(t *testing.T) { // AG-7, AG-9, AG-11, AG-12
	w := newWorld(t)
	r := w.request(t)
	env := r.Seal(w.agent, w.identity())
	got, err := w.open(r, env)
	if err != nil {
		t.Fatal(err)
	}
	if got.Hash() != r.Hash() || got.Purpose != "push the release tag" {
		t.Fatal("request changed")
	}
	if err := CheckBundle(w.record, w.agent.Bundle()); err != nil {
		t.Fatal(err)
	}
	s, err := Check(w.record, got, t0+10)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := Decide(w.d.Identity(), w.agent.Bundle(), got, s, true, []byte(testValue), w.d.Authority(), t0+11)
	if err != nil {
		t.Fatal(err)
	}
	d, err := OpenDecision(w.agent, w.owner, r, dec)
	if err != nil {
		t.Fatal(err)
	}
	two := &Request{Hosts: []string{"api.example.org", "example.org"}}
	if got.Destination() != "api.example.org" || two.Destination() != "api.example.org, example.org" {
		t.Fatalf("destinations %q, %q", got.Destination(), two.Destination())
	}
	if string(d.Value) != testValue || d.Window != 120 || d.Approver != w.d.Authority() || d.At != t0+11 {
		t.Fatalf("decision: %v %d", d.Value, d.Window)
	}
	if fmt.Sprint(*d) != crypto.Redacted || fmt.Sprintf("%#v", *d) != crypto.Redacted {
		t.Fatal("decision prints its value")
	}
	deny, err := Decide(w.d.Identity(), w.agent.Bundle(), got, s, false, nil, w.d.Authority(), t0+12)
	if err != nil {
		t.Fatal(err)
	}
	if d, err := OpenDecision(w.agent, w.owner, r, deny); !errors.Is(err, ErrDenied) || d == nil || d.Decision != Deny {
		t.Fatalf("deny: %v", err)
	}
	// A decision is bound to its request: the same envelope does not open for another request.
	r2 := w.request(t)
	if _, err := OpenDecision(w.agent, w.owner, r2, dec); !errors.Is(err, crypto.ErrWrongContext) {
		t.Fatalf("other request: %v", err)
	}
	// Changing anything of the request changes request_hash and so ctx_dec.
	r3 := *r
	r3.Hosts = []string{"evil.example.org"}
	if _, err := OpenDecision(w.agent, w.owner, &r3, dec); !errors.Is(err, crypto.ErrWrongContext) {
		t.Fatalf("other host: %v", err)
	}
}

// longHosts returns items.MaxAgentHosts sorted hosts of n bytes in all.
func longHosts(n int) []string {
	hosts := make([]string, items.MaxAgentHosts)
	for i := range hosts {
		size := n / len(hosts)
		if i < n%len(hosts) {
			size++
		}
		hosts[i] = string(rune('a'+i)) + strings.Repeat("x", size-len(".org")-1) + ".org"
	}
	return hosts
}

func TestNewRequestRanges(t *testing.T) { // AG-3, AG-7
	w := newWorld(t)
	cases := []struct {
		name string
		mod  func(p *Params)
		now  uint64
		ok   bool
	}{
		{"valid", func(*Params) {}, t0, true},
		{"plain", func(p *Params) { p.Mode = ModePlain }, t0, true},
		{"no purpose", func(p *Params) { p.Purpose = "" }, t0, true},
		{"bad handle", func(p *Params) { p.Handle = "Forgejo" }, t0, false},
		{"bad host", func(p *Params) { p.Hosts = []string{"localhost"} }, t0, false},
		{"no host", func(p *Params) { p.Hosts = nil }, t0, false},
		{"two hosts", func(p *Params) { p.Hosts = []string{"api.example.org", "example.org"} }, t0, true},
		{"unsorted hosts", func(p *Params) { p.Hosts = []string{"example.org", "api.example.org"} }, t0, false},
		{"most host bytes", func(p *Params) { p.Hosts = longHosts(MaxHostBytes) }, t0, true},
		{"too many host bytes", func(p *Params) { p.Hosts = longHosts(MaxHostBytes + 1) }, t0, false},
		{"bad mode", func(p *Params) { p.Mode = "env" }, t0, false},
		{"window 0", func(p *Params) { p.Window = 0 }, t0, false},
		{"window max", func(p *Params) { p.Window = items.MaxAgentWindow }, t0, true},
		{"window too long", func(p *Params) { p.Window = items.MaxAgentWindow + 1 }, t0, false},
		{"bad purpose", func(p *Params) { p.Purpose = "a\nb" }, t0, false},
		{"no clock", func(*Params) {}, 0, false},
	}
	for _, tc := range cases {
		p := w.params()
		tc.mod(&p)
		_, err := NewRequest(p, tc.now)
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.name, err)
		}
		if err != nil && !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	r := w.request(t)
	r.V = 2
	if r.valid() {
		t.Fatal("version 2")
	}
}

func TestValidPurpose(t *testing.T) {
	for s, want := range map[string]bool{
		"": true, "deploy": true, "überall": true, strings.Repeat("a", MaxPurpose): true, "a b": true, "~": true,
		strings.Repeat("a", MaxPurpose+1): false, "ü": false, "a\x00": false, "a\x1fb": false, "a\x7f": false,
		"a\u0085": false, "a\u009f": false, "\xff": false, "a\u202eb": false, "a\u200db": false, "\u2066x": false,
	} {
		if got := ValidPurpose(s); got != want {
			t.Errorf("%q: %v", s, got)
		}
	}
}

// sealRaw signcrypts an arbitrary request payload, padded to RequestPayload, under the ctx of r.
func (w *world) sealRaw(r *Request, payload []byte) []byte {
	return must(crypto.SCSeal(w.agent, w.identity(), requestCtxBytes(r.Account, r.Agent, r.Request),
		pad(payload, RequestPayload)))
}

func TestOpenRequestRejects(t *testing.T) { // AG-9
	w := newWorld(t)
	r := w.request(t)
	env := r.Seal(w.agent, w.identity())
	other := crypto.GenerateAuthorityKeys()
	if _, err := OpenRequest(w.d.Identity(), other.Bundle(), r.Account, r.Agent, r.Request, env); !errors.Is(err,
		crypto.ErrWrongSender) {
		t.Fatalf("other bundle: %v", err)
	}
	for name, ids := range map[string][3]logs.ID{
		"account": {{1}, r.Agent, r.Request}, "agent": {r.Account, logs.ID{1}, r.Request},
		"request": {r.Account, r.Agent, logs.ID{1}},
	} {
		if _, err := OpenRequest(w.d.Identity(), w.agent.Bundle(), ids[0], ids[1], ids[2], env); !errors.Is(err,
			crypto.ErrWrongContext) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Payloads under the right ctx that must not be accepted.
	mod := func(f func(*Request)) []byte {
		c := *r
		f(&c)
		return must(cbor.Marshal(&c))
	}
	for name, payload := range map[string][]byte{
		"not cbor":      {0xff},
		"version":       mod(func(c *Request) { c.V = 2 }),
		"other account": mod(func(c *Request) { c.Account = logs.ID{9} }),
		"other agent":   mod(func(c *Request) { c.Agent = logs.ID{9} }),
		"other request": mod(func(c *Request) { c.Request = logs.ID{9} }),
	} {
		if _, err := w.open(r, w.sealRaw(r, payload)); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestCheckBundle(t *testing.T) {
	w := newWorld(t)
	if err := CheckBundle(w.record, crypto.GenerateAuthorityKeys().Bundle()); !errors.Is(err, ErrKid) {
		t.Fatal(err)
	}
	// A pinned kid below and above the bundle's: only equality passes.
	for _, b := range []byte{0x00, 0xff} {
		rec := *w.record
		rec.Kid = bytes.Repeat([]byte{b}, 32)
		if err := CheckBundle(&rec, w.agent.Bundle()); !errors.Is(err, ErrKid) {
			t.Fatalf("kid %x: %v", b, err)
		}
	}
}

func TestDecodeTrailingAndLimits(t *testing.T) {
	w := newWorld(t)
	r := w.request(t)
	if _, err := decodeRequest(pad(append(r.Encode(), 1), RequestPayload)); !errors.Is(err, ErrMalformed) {
		t.Fatalf("request with trailing data: %v", err)
	}
	// A non-canonical encoding (window 300 as a 4-byte integer) decodes, but is refused.
	enc := r.Encode()
	canon := append([]byte("\x66window"), 0x19, 0x01, 0x2c)
	long := append([]byte("\x66window"), 0x1a, 0, 0, 0x01, 0x2c)
	if !bytes.Contains(enc, canon) {
		t.Fatal("fixture: window not found")
	}
	if _, err := decodeRequest(pad(bytes.Replace(enc, canon, long, 1), RequestPayload)); !errors.Is(err, ErrMalformed) {
		t.Fatalf("non-canonical request: %v", err)
	}
	d := must(cbor.Marshal(Decision{V: Version, HintKey: testHintKey, Decision: Approve, Value: []byte("v"), Window: 1, Approver: logs.ID{1}, At: 1}))
	if _, err := decodeDecision(pad(append(d, 1), DecisionPayload)); !errors.Is(err, ErrMalformed) {
		t.Fatalf("decision with trailing data: %v", err)
	}
	if _, err := decodeDecision(pad(d, DecisionPayload)); err != nil {
		t.Fatalf("padded decision: %v", err)
	}
	// Only payloads of exactly the padded size reach the decoder (OI-242): one byte more or less is refused before
	// anything is allocated.
	for name, c := range map[string]struct {
		b      []byte
		decode func([]byte) error
	}{
		"request over":   {pad(enc, RequestPayload+1), func(b []byte) error { _, err := decodeRequest(b); return err }},
		"request under":  {pad(enc, RequestPayload-1), func(b []byte) error { _, err := decodeRequest(b); return err }},
		"decision over":  {pad(d, DecisionPayload+1), func(b []byte) error { _, err := decodeDecision(b); return err }},
		"decision under": {pad(d, DecisionPayload-1), func(b []byte) error { _, err := decodeDecision(b); return err }},
	} {
		if err := c.decode(c.b); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
		if n := testing.AllocsPerRun(5, func() { _ = c.decode(c.b) }); n != 0 {
			t.Errorf("%s: %v allocations", name, n)
		}
	}
	if _, err := decodeRequest(pad(enc, RequestPayload)); err != nil {
		t.Fatalf("padded request: %v", err)
	}
}

func TestCheckValue(t *testing.T) { // AG-9, PX-12
	w := newWorld(t)
	r := w.request(t)
	if err := CheckValue(r, make([]byte, MinProxyValue)); err != nil {
		t.Fatal(err)
	}
	if err := CheckValue(r, make([]byte, MinProxyValue-1)); !errors.Is(err, ErrShortValue) {
		t.Fatal(err)
	}
	r.Mode = ModePlain
	if err := CheckValue(r, []byte("1")); err != nil {
		t.Fatal(err)
	}
}

func TestPadding(t *testing.T) { // OI-242
	if got := pad([]byte{1, 2}, 5); !bytes.Equal(got, []byte{1, 2, 0x80, 0, 0}) {
		t.Fatalf("pad: %x", got)
	}
	if got, err := unpad([]byte{1, 0, 0x80, 0, 0}, 5); err != nil || !bytes.Equal(got, []byte{1, 0}) {
		t.Fatalf("unpad: %x %v", got, err)
	}
	if got, err := unpad([]byte{0x80, 0, 0}, 3); err != nil || len(got) != 0 {
		t.Fatalf("unpad of nothing: %x %v", got, err)
	}
	for name, p := range map[string][]byte{
		"no marker":    {0, 0, 0, 0, 0},
		"other marker": {1, 2, 0x81, 0, 0},
		"marker 0x40":  {1, 2, 0x40, 0, 0},
		"short":        {1, 0x80, 0, 0},
	} {
		if _, err := unpad(p, 5); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestSizesRevealNothing (23 L5, OI-242): every request envelope has one size whatever the lengths of handle, host
// and purpose, and every decision envelope one size, approve or deny, whatever the value's length.
func TestSizesRevealNothing(t *testing.T) {
	w := newWorld(t)
	label := strings.Repeat("a", 63)
	host := strings.Join([]string{label, label, label, strings.Repeat("b", 61)}, ".") + ":65535"
	if len(host) != 253+6 || !ValidHosts([]string{host}) {
		t.Fatal("fixture: longest host", len(host))
	}
	largest := &Request{V: Version, Account: logs.ID{1}, Agent: logs.ID{2}, Request: logs.ID{3},
		Handle: strings.Repeat("h", 63), Hosts: longHosts(MaxHostBytes), Mode: ModeProxy, Window: items.MaxAgentWindow,
		Purpose: strings.Repeat("p", MaxPurpose), Created: ^uint64(0)}
	if !largest.valid() || len(largest.Encode()) >= RequestPayload {
		t.Fatalf("the largest request does not fit: %d bytes", len(largest.Encode()))
	}
	small := w.request(t)
	if len(small.Seal(w.agent, w.identity())) != len(largest.Seal(w.agent, w.identity())) {
		t.Fatal("request envelopes differ in size")
	}
	s, _ := w.record.Secret("forgejo")
	sizes := map[int]bool{}
	for _, c := range []struct {
		approve bool
		value   []byte
	}{{true, []byte("v")}, {true, make([]byte, MaxValue)}, {false, nil}} {
		env, err := Decide(w.d.Identity(), w.agent.Bundle(), small, s, c.approve, c.value, w.d.Authority(), ^uint64(0))
		if err != nil {
			t.Fatal(err)
		}
		sizes[len(env)] = true
	}
	if len(sizes) != 1 {
		t.Fatalf("decision envelopes differ in size: %v", sizes)
	}
}

func TestCheck(t *testing.T) { // AG-5, AG-9
	w := newWorld(t)
	cases := []struct {
		name   string
		mod    func(r *Request, rec *items.AgentRecord)
		now    uint64
		err    error
		handle string
	}{
		{"proxy", func(*Request, *items.AgentRecord) {}, t0, nil, "forgejo"},
		{"oldest", func(*Request, *items.AgentRecord) {}, t0 + MaxAge, nil, "forgejo"},
		{"too old", func(*Request, *items.AgentRecord) {}, t0 + MaxAge + 1, ErrStale, ""},
		{"furthest ahead", func(r *Request, _ *items.AgentRecord) { r.Created = t0 + MaxAhead }, t0, nil, "forgejo"},
		{"too far ahead", func(r *Request, _ *items.AgentRecord) { r.Created = t0 + MaxAhead + 1 }, t0, ErrStale, ""},
		{"record expired", func(_ *Request, rec *items.AgentRecord) { rec.Expires = t0 }, t0, ErrRecordExpired, ""},
		{"record valid", func(_ *Request, rec *items.AgentRecord) { rec.Expires = t0 + 1 }, t0, nil, "forgejo"},
		{"unknown handle", func(r *Request, _ *items.AgentRecord) { r.Handle = "aws" }, t0, ErrNotAllowed, ""},
		{"other host", func(r *Request, _ *items.AgentRecord) { r.Hosts = []string{"upload.example.org"} }, t0, ErrNotAllowed, ""},
		{"one other host", func(r *Request, _ *items.AgentRecord) { r.Hosts = append(r.Hosts, "upload.example.org") }, t0, ErrNotAllowed, ""},
		{"plain refused", func(r *Request, _ *items.AgentRecord) { r.Mode = ModePlain }, t0, ErrNotAllowed, ""},
		{"plain allowed", func(r *Request, _ *items.AgentRecord) {
			r.Mode, r.Handle, r.Hosts = ModePlain, "pypi", []string{"upload.example.org"}
		}, t0, nil, "pypi"},
	}
	for _, tc := range cases {
		r := w.request(t)
		rec := *w.record
		tc.mod(r, &rec)
		s, err := Check(&rec, r, tc.now)
		if !errors.Is(err, tc.err) {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if s.Handle != tc.handle {
			t.Errorf("%s: secret %q", tc.name, s.Handle)
		}
	}
}

func TestGranted(t *testing.T) {
	r := &Request{Window: 200}
	if Granted(r, items.AgentSecret{}) != 200 || Granted(r, items.AgentSecret{Window: 100}) != 100 {
		t.Fatal("granted")
	}
}

func TestDecideRejects(t *testing.T) { // AG-11
	w := newWorld(t)
	r := w.request(t)
	s, _ := w.record.Secret("forgejo")
	for name, v := range map[string][]byte{"empty": nil, "too large": make([]byte, MaxValue+1)} {
		if _, err := Decide(w.d.Identity(), w.agent.Bundle(), r, s, true, v, w.d.Authority(), t0); !errors.Is(err,
			ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := Decide(w.d.Identity(), w.agent.Bundle(), r, s, true, make([]byte, MaxValue), w.d.Authority(),
		t0); err != nil {
		t.Fatalf("max value: %v", err)
	}
}

// sealDecision signcrypts an arbitrary decision payload, padded to DecisionPayload, for r from the account identity.
func (w *world) sealDecision(r *Request, payload []byte) []byte {
	return must(crypto.SCSeal(w.d.Identity(), w.agent.Bundle(), decisionCtxBytes(r), pad(payload, DecisionPayload)))
}

func TestOpenDecisionRejects(t *testing.T) { // AG-12
	w := newWorld(t)
	r := w.request(t)
	ok := Decision{V: Version, HintKey: testHintKey, Decision: Approve, Value: []byte(testValue), Window: 300, Approver: w.d.Authority(),
		At: t0}
	mod := func(f func(*Decision)) []byte {
		d := ok
		f(&d)
		return must(cbor.Marshal(&d))
	}
	if _, err := OpenDecision(w.agent, w.owner, r, w.sealDecision(r, mod(func(*Decision) {}))); err != nil {
		t.Fatalf("valid: %v", err)
	}
	// PX-12: in mode proxy a value of MinProxyValue bytes passes, one byte less is refused; plain mode takes any.
	if _, err := OpenDecision(w.agent, w.owner, r, w.sealDecision(r, mod(func(d *Decision) {
		d.Value = make([]byte, MinProxyValue)
	}))); err != nil {
		t.Fatalf("value of MinProxyValue bytes: %v", err)
	}
	plain := *r
	plain.Mode = ModePlain
	if _, err := OpenDecision(w.agent, w.owner, &plain, w.sealDecision(&plain, mod(func(d *Decision) {
		d.Value = []byte("v")
	}))); err != nil {
		t.Fatalf("short value in plain mode: %v", err)
	}
	if _, err := OpenDecision(w.agent, w.owner, r, w.sealDecision(r, mod(func(d *Decision) {
		d.Value = make([]byte, MaxValue)
	}))); err != nil {
		t.Fatalf("max value: %v", err)
	}
	cases := map[string]struct {
		payload []byte
		err     error
	}{
		"not cbor":         {[]byte{0xff}, ErrMalformed},
		"version":          {mod(func(d *Decision) { d.V = 2 }), ErrMalformed},
		"unknown decision": {mod(func(d *Decision) { d.Decision = "maybe" }), ErrMalformed},
		"approve no value": {mod(func(d *Decision) { d.Value = nil }), ErrMalformed},
		"value too large":  {mod(func(d *Decision) { d.Value = make([]byte, MaxValue+1) }), ErrMalformed},
		"value too short":  {mod(func(d *Decision) { d.Value = make([]byte, MinProxyValue-1) }), ErrShortValue},
		"window 0":         {mod(func(d *Decision) { d.Window = 0 }), ErrMalformed},
		"window too long":  {mod(func(d *Decision) { d.Window = 301 }), ErrMalformed},
		"no hint key":      {mod(func(d *Decision) { d.HintKey = nil }), ErrMalformed},
		"deny with value":  {mod(func(d *Decision) { d.Decision, d.Window = Deny, 0 }), ErrMalformed},
		"deny with window": {mod(func(d *Decision) { d.Decision, d.Value = Deny, nil }), ErrMalformed},
		"unknown approver": {mod(func(d *Decision) { d.Approver = logs.ID{9} }), ErrApprover},
		"recovery code":    {mod(func(d *Decision) { d.Approver = w.reco }), ErrApprover},
	}
	for name, tc := range cases {
		if _, err := OpenDecision(w.agent, w.owner, r, w.sealDecision(r, tc.payload)); !errors.Is(err, tc.err) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A decision signed by another key than the account identity (the server's own).
	forged := must(crypto.SCSeal(crypto.GenerateAuthorityKeys(), w.agent.Bundle(), decisionCtxBytes(r),
		mod(func(*Decision) {})))
	if _, err := OpenDecision(w.agent, w.owner, r, forged); !errors.Is(err, crypto.ErrWrongSender) {
		t.Fatalf("forged: %v", err)
	}
}

func TestDeviceOK(t *testing.T) {
	dev := &logs.Authority{AuthorityRecord: logs.AuthorityRecord{Kind: logs.AuthorityDevice}}
	removed := &logs.Authority{AuthorityRecord: logs.AuthorityRecord{Kind: logs.AuthorityDevice}, Removed: true}
	if !deviceOK(dev, true) || deviceOK(dev, false) || deviceOK(removed, true) {
		t.Fatal("deviceOK")
	}
}

func TestValidMode(t *testing.T) {
	if !validMode(ModeProxy) || !validMode(ModePlain) || validMode("") {
		t.Fatal("modes")
	}
}

func TestMustPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("no panic")
		}
	}()
	must(0, errors.New("x"))
}

func TestErrorText(t *testing.T) {
	if ErrDenied.Error() != string(ErrDenied) {
		t.Fatal("error text")
	}
}
