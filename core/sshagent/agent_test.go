package sshagent

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
)

// load loads keys with the given policies (by test key name).
func (ta *testAgent) load(t testing.TB, ps map[string]Policy) {
	t.Helper()
	var ks []Key
	for _, name := range []string{"ed", "ed2", "ec", "rsa"} {
		p, ok := ps[name]
		if !ok {
			continue
		}
		k := keys(t)[name]
		ks = append(ks, Key{Blob: k.PublicBlob(), Comment: name + "@example.org", Policy: p, Signer: keySigner{k: k}})
	}
	ta.Load(ks)
}

func TestFraming(t *testing.T) {
	ta := newTestAgent(t, 0)
	hdr := func(n uint32) []byte { return binary.BigEndian.AppendUint32(nil, n) }
	cases := []struct {
		name string
		in   []byte
		want error
	}{
		{"empty input", nil, nil},
		{"zero length", hdr(0), ErrMessage},
		{"over the limit", hdr(MaxMessage + 1), ErrMessage},
		{"short header", []byte{0, 0}, io.ErrUnexpectedEOF},
		{"short body", append(hdr(5), 1), io.ErrUnexpectedEOF},
		{"body missing", hdr(5), io.ErrUnexpectedEOF},
	}
	for _, c := range cases {
		cn := &fakeConn{in: bytes.NewReader(c.in)}
		if err := ta.Serve(context.Background(), cn, Peer{}); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
		if cn.out.Len() != 0 {
			t.Errorf("%s: answered", c.name)
		}
	}
	// A message of exactly the limit is read (and refused as an unknown type).
	big := append(hdr(MaxMessage), 99)
	big = append(big, make([]byte, MaxMessage-1)...)
	cn := &fakeConn{in: bytes.NewReader(big)}
	noErr(t, ta.Serve(context.Background(), cn, Peer{}))
	if a := answers(t, cn.out.Bytes()); len(a) != 1 || a[0].typ != msgFailure {
		t.Fatalf("max message: %+v", a)
	}
	// Deadlines: the idle deadline before the header, the read deadline for the body and the answer.
	cn = &fakeConn{in: bytes.NewReader(msg(msgRequestIdentities, nil))}
	noErr(t, ta.Serve(context.Background(), cn, Peer{}))
	now := ta.clock.now()
	want := []time.Time{now.Add(IdleTimeout), now.Add(ReadTimeout), now.Add(ReadTimeout), now.Add(IdleTimeout)}
	if !slices.Equal(cn.deadlines, want) {
		t.Fatalf("deadlines %v, want %v", cn.deadlines, want)
	}
	for i := 1; i <= 3; i++ {
		cn := &fakeConn{in: bytes.NewReader(msg(msgRequestIdentities, nil)), failAt: i}
		if err := ta.Serve(context.Background(), cn, Peer{}); !errors.Is(err, errDeadline) {
			t.Errorf("deadline %d: %v", i, err)
		}
	}
	werr := errors.New("write")
	cn = &fakeConn{in: bytes.NewReader(msg(msgRequestIdentities, nil)), writeErr: werr}
	if err := ta.Serve(context.Background(), cn, Peer{}); !errors.Is(err, werr) {
		t.Fatalf("write: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := ta.Serve(ctx, &fakeConn{in: bytes.NewReader(msg(msgRequestIdentities, nil))}, Peer{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled: %v", err)
	}
}

func TestErrorText(t *testing.T) {
	if ErrMessage.Error() != string(ErrMessage) {
		t.Fatal(ErrMessage.Error())
	}
}

func TestConnectionLimit(t *testing.T) {
	ta := newTestAgent(t, 0)
	ta.conns = MaxConnections - 1
	noErr(t, ta.Serve(context.Background(), &fakeConn{in: bytes.NewReader(nil)}, Peer{}))
	if ta.conns != MaxConnections-1 {
		t.Fatalf("connection not released: %d", ta.conns)
	}
	ta.conns = MaxConnections + 1 // never reached; the limit is a bound, not a value
	if err := ta.Serve(context.Background(), &fakeConn{in: bytes.NewReader(nil)}, Peer{}); !errors.Is(err, ErrTooManyConnections) {
		t.Fatalf("above the limit: %v", err)
	}
	ta.conns = MaxConnections
	if err := ta.Serve(context.Background(), &fakeConn{in: bytes.NewReader(nil)}, Peer{}); !errors.Is(err, ErrTooManyConnections) {
		t.Fatalf("limit: %v", err)
	}
}

func TestMessages(t *testing.T) {
	ta := newTestAgent(t, 0)
	ta.load(t, map[string]Policy{"ed": {Namespaces: []string{"git"}}}) // the malformed request would be signable
	got := ta.run(t, nil,
		msg(msgRequestIdentities, []byte{0}), // body where none belongs
		msg(17, nil),
		msg(22, nil),
		ext("unknown@example.org", nil),
		msg(msgExtension, []byte{0, 0, 0, 9}),
		ext(extQuery, nil),
		ext(extQuery, []byte{1}),
		msg(msgSignRequest, []byte{0, 0, 0, 1}),
		msg(msgSignRequest, append(binary.BigEndian.AppendUint32(str(str(nil, keys(t)["ed"].PublicBlob()), sshsig("git")), 0), 0)), // trailing byte
	)
	types := []byte{msgFailure, msgFailure, msgFailure, msgExtensionFailure, msgFailure, msgSuccess, msgFailure,
		msgFailure, msgFailure}
	if len(got) != len(types) {
		t.Fatalf("%d answers", len(got))
	}
	for i, a := range got {
		if a.typ != types[i] {
			t.Errorf("answer %d: type %d, want %d", i, a.typ, types[i])
		}
	}
	r := newReader(got[5].body)
	var names []string
	for len(r.b) > 0 {
		names = append(names, string(r.str()))
	}
	if !slices.Equal(names, []string{extQuery, extSessionBind, ExtSymbolon}) {
		t.Fatalf("query: %v", names)
	}
}

// identityList parses an identities answer into blob → comment.
func identityList(t *testing.T, a answer) map[string]string {
	t.Helper()
	if a.typ != msgIdentitiesAnswer {
		t.Fatalf("type %d", a.typ)
	}
	r := newReader(a.body)
	n := r.u32()
	out := map[string]string{}
	for range n {
		blob := r.str()
		out[string(blob)] = string(r.str())
	}
	if !r.done() {
		t.Fatal("malformed identities answer")
	}
	return out
}

func TestIdentitiesAndLoad(t *testing.T) {
	ta := newTestAgent(t, time.Hour)
	if got := identityList(t, ta.run(t, nil, msg(msgRequestIdentities, nil))[0]); len(got) != 0 || !ta.Locked() {
		t.Fatalf("locked agent lists %v", got)
	}
	ed, ed2, ec := keys(t)["ed"], keys(t)["ed2"], keys(t)["ec"]
	n := ta.Load([]Key{
		{Blob: ed.PublicBlob(), Comment: "alice@example.org"},
		{Blob: ed2.PublicBlob(), Comment: "prod\x1b[31m root"},
		{Blob: ec.PublicBlob()},
		{Blob: []byte("not a key")},
		{Blob: ed.PublicBlob(), Comment: "duplicate"},
	})
	if n != 3 {
		t.Fatalf("loaded %d", n)
	}
	got := identityList(t, ta.run(t, nil, msg(msgRequestIdentities, nil))[0])
	want := map[string]string{string(ed.PublicBlob()): "alice@example.org", string(ed2.PublicBlob()): ed2.Fingerprint(),
		string(ec.PublicBlob()): ec.Fingerprint()}
	if len(got) != len(want) {
		t.Fatalf("identities %v", got)
	}
	for b, c := range want {
		if got[b] != c {
			t.Errorf("comment %q, want %q", got[b], c)
		}
	}
	// The lifetime locks the agent exactly at its end.
	ta.clock.add(time.Hour - time.Second)
	if ta.Locked() {
		t.Fatal("locked before the end of the lifetime")
	}
	ta.clock.add(time.Second)
	if !ta.Locked() {
		t.Fatal("not locked at the end of the lifetime")
	}
	if got := identityList(t, ta.run(t, nil, msg(msgRequestIdentities, nil))[0]); len(got) != 0 {
		t.Fatalf("expired agent lists %v", got)
	}
	// Lock drops keys; Load without lifetime never expires.
	tb := newTestAgent(t, -time.Hour) // a negative lifetime is none
	tb.Load([]Key{{Blob: ed.PublicBlob()}})
	tb.clock.add(1000 * time.Hour)
	if tb.Locked() {
		t.Fatal("agent without lifetime expired")
	}
	tb.Lock()
	if !tb.Locked() || tb.find(ed.PublicBlob()) != nil {
		t.Fatal("Lock kept the key")
	}
}

func TestBind(t *testing.T) {
	ta := newTestAgent(t, 0)
	host, host2 := keys(t)["host"], keys(t)["host2"]
	good := bindFrame(t, host, sid(1), false)
	sig, _ := host.Sign(sid(1), host.Type())
	s := &session{}
	got := ta.run(t, s,
		ext(extSessionBind, bindBody(host.PublicBlob(), sid(1), sig, 2)),            // flag 2
		ext(extSessionBind, append(bindBody(host.PublicBlob(), sid(1), sig, 0), 0)), // trailing
		ext(extSessionBind, bindBody(host.PublicBlob(), sid(2), sig, 0)),            // signature of another id
		good,
		good, // after an authentication binding nothing binds, not even the same one
	)
	for i, want := range []byte{msgFailure, msgFailure, msgFailure, msgSuccess, msgFailure} {
		if got[i].typ != want {
			t.Errorf("answer %d: %d, want %d", i, got[i].typ, want)
		}
	}
	if len(s.binds) != 1 || s.binds[0].forwarded {
		t.Fatalf("bindings %+v", s.binds)
	}

	// Forwarding bindings: the same id again succeeds only with the same host and flag and adds nothing.
	s = &session{}
	got = ta.run(t, s,
		bindFrame(t, host, sid(1), true),
		bindFrame(t, host, sid(1), true),
		bindFrame(t, host2, sid(1), true),
		bindFrame(t, host, sid(1), false),
		bindFrame(t, host2, sid(2), true),
	)
	for i, want := range []byte{msgSuccess, msgSuccess, msgFailure, msgFailure, msgSuccess} {
		if got[i].typ != want {
			t.Errorf("forwarding answer %d: %d, want %d", i, got[i].typ, want)
		}
	}
	if len(s.binds) != 2 {
		t.Fatalf("%d bindings", len(s.binds))
	}

	// At most MaxBindings.
	s = &session{}
	var frames [][]byte
	for i := range MaxBindings + 1 {
		frames = append(frames, bindFrame(t, host, sid(byte(10+i)), true))
	}
	got = ta.run(t, s, frames...)
	s.binds = append(s.binds, s.binds[0]) // above the limit
	if ta.run(t, s, bindFrame(t, host, sid(99), true))[0].typ != msgFailure {
		t.Fatal("binding above the limit")
	}
	s.binds = s.binds[:MaxBindings]
	if got[MaxBindings-1].typ != msgSuccess || got[MaxBindings].typ != msgFailure || len(s.binds) != MaxBindings {
		t.Fatalf("binding limit: %d bindings, last answers %d %d", len(s.binds), got[MaxBindings-1].typ, got[MaxBindings].typ)
	}
}

// sign sends one sign request on session s and returns the signature (nil if refused).
func (ta *testAgent) sign(t *testing.T, s *session, key *crypto.SSHKey, data []byte, flags uint32) []byte {
	t.Helper()
	a := ta.run(t, s, signReq(key.PublicBlob(), data, flags))[0]
	if a.typ == msgFailure {
		return nil
	}
	if a.typ != msgSignResponse {
		t.Fatalf("answer type %d", a.typ)
	}
	r := newReader(a.body)
	sig := r.str()
	if !r.done() {
		t.Fatal("malformed sign response")
	}
	return sig
}

// lastReason returns the reason of the last log event.
func (ta *testAgent) lastReason(t *testing.T) string {
	t.Helper()
	if len(ta.events) == 0 {
		t.Fatal("no event")
	}
	return ta.events[len(ta.events)-1].Reason
}

// refused checks that the last request was refused for reason.
func (ta *testAgent) refused(t *testing.T, sig []byte, reason string) {
	t.Helper()
	if sig != nil {
		t.Fatalf("signed, want refusal %q", reason)
	}
	if ta.events[len(ta.events)-1].Allowed {
		t.Fatal("refusal logged as allowed")
	}
	if r := ta.lastReason(t); r != reason {
		t.Fatalf("refused for %q, want %q", r, reason)
	}
}

func TestSignAlgorithms(t *testing.T) {
	ta := newTestAgent(t, 0)
	ta.load(t, map[string]Policy{"ed": {Namespaces: []string{"git"}}, "rsa": {Namespaces: []string{"git"}}})
	ed, rsa := keys(t)["ed"], keys(t)["rsa"]
	data := sshsig("git")
	format := func(sig []byte) string { return string(newReader(sig).str()) }
	for flags, want := range map[uint32]string{2: crypto.SSHAlgRSASHA256, 4: crypto.SSHAlgRSASHA512, 6: crypto.SSHAlgRSASHA256} {
		if f := format(ta.sign(t, &session{}, rsa, data, flags)); f != want {
			t.Errorf("flags %d: %s", flags, f)
		}
	}
	ta.refused(t, ta.sign(t, &session{}, rsa, data, 0), "algorithm")
	ta.refused(t, ta.sign(t, &session{}, rsa, data, 8), "algorithm")
	ta.refused(t, ta.sign(t, &session{}, ed, data, 1), "algorithm")
	if f := format(ta.sign(t, &session{}, ed, data, 2)); f != crypto.SSHTypeEd25519 {
		t.Fatalf("ed25519 with an RSA flag: %s", f)
	}
	ta.load(t, map[string]Policy{"rsa": {Namespaces: []string{"git"}, SHA1: true}})
	if f := format(ta.sign(t, &session{}, rsa, data, 0)); f != crypto.SSHTypeRSA {
		t.Fatalf("SHA-1 allowed locally: %s", f)
	}
	if ta.refresh == 0 {
		t.Fatal("refresh hook not called")
	}
	// An unknown key is refused without a log event.
	n := len(ta.events)
	if ta.sign(t, &session{}, keys(t)["ec"], data, 0) != nil || len(ta.events) != n {
		t.Fatal("unknown key")
	}
}

func TestSignRules(t *testing.T) {
	ed, ed2 := keys(t)["ed"], keys(t)["ed2"]
	host, host2 := keys(t)["host"], keys(t)["host2"]
	hostRule := []items.SSHHostRule{{Key: host.PublicBlob()}}
	ta := newTestAgent(t, 0)
	ta.decide = func(Request) Decision { return Once }
	bound := func(fwd ...bool) *session {
		s := &session{}
		for i, f := range fwd {
			if got := ta.run(t, s, bindFrame(t, host, sid(byte(i+1)), f)); got[0].typ != msgSuccess {
				t.Fatal("bind failed")
			}
		}
		return s
	}
	last := func(s *session) []byte { return s.binds[len(s.binds)-1].sid }

	// SSHSIG: namespace list.
	ta.load(t, map[string]Policy{"ed": {Namespaces: []string{"git"}}})
	ta.refused(t, ta.sign(t, &session{}, ed, sshsig("file"), 0), "namespace")
	if ta.sign(t, &session{}, ed, sshsig("git"), 0) == nil {
		t.Fatal("git signature refused")
	}
	ta.refused(t, ta.sign(t, &session{}, ed, []byte("garbage"), 0), "sign data")

	// Userauth: key blob, binding, session, host key.
	ta.refused(t, ta.sign(t, &session{}, ed, userauth(sid(1), ed2, nil), 0), "key blob")
	s := bound(false)
	ta.refused(t, ta.sign(t, s, ed, userauth(sid(9), ed, nil), 0), "session")
	ta.refused(t, ta.sign(t, s, ed, userauth(last(s), ed, host2.PublicBlob()), 0), "host key")
	if ta.sign(t, s, ed, userauth(last(s), ed, host.PublicBlob()), 0) == nil {
		t.Fatal("hostbound login refused")
	}
	if ta.sign(t, s, ed, userauth(last(s), ed, nil), 0) == nil {
		t.Fatal("publickey login refused")
	}

	// Forwarding: forbidden by default; allowed, the forwarding hop itself is no destination.
	s = bound(true, false)
	ta.refused(t, ta.sign(t, s, ed, userauth(last(s), ed, nil), 0), "destination")
	ta.load(t, map[string]Policy{"ed": {Forwarding: true}})
	if ta.sign(t, s, ed, userauth(last(s), ed, nil), 0) == nil {
		t.Fatal("allowed forwarding refused")
	}
	s = bound(true)
	ta.refused(t, ta.sign(t, s, ed, userauth(last(s), ed, nil), 0), "forwarding hop")

	// Destinations: restricted keys need a binding to an allowed host.
	ta.load(t, map[string]Policy{"ed": {Restricted: true, Hosts: hostRule}})
	ta.refused(t, ta.sign(t, &session{}, ed, userauth(sid(1), ed, nil), 0), "no binding")
	s = bound(false)
	if ta.sign(t, s, ed, userauth(last(s), ed, nil), 0) == nil {
		t.Fatal("allowed destination refused")
	}
	ta.load(t, map[string]Policy{"ed": {Restricted: true, Hosts: []items.SSHHostRule{{Key: host2.PublicBlob()}}}})
	ta.refused(t, ta.sign(t, s, ed, userauth(last(s), ed, nil), 0), "destination")
	if got := identityList(t, ta.run(t, s, msg(msgRequestIdentities, nil))[0]); len(got) != 0 {
		t.Fatal("identity of another destination listed")
	}
	if got := identityList(t, ta.run(t, &session{}, msg(msgRequestIdentities, nil))[0]); len(got) != 1 {
		t.Fatal("restricted key not listed without a binding")
	}

	// A signer that fails.
	ta.Load([]Key{{Blob: ed.PublicBlob(), Policy: Policy{Namespaces: []string{"git"}}, Signer: keySigner{err: errors.New("x")}}})
	ta.refused(t, ta.sign(t, &session{}, ed, sshsig("git"), 0), "signer")
}

func TestConfirmation(t *testing.T) {
	ed, host := keys(t)["ed"], keys(t)["host"]
	ta := newTestAgent(t, 0)
	ta.load(t, map[string]Policy{"ed": {Confirm: true, Namespaces: []string{"git"}, Forwarding: true}})

	// Deny, once, ten minutes.
	ta.refused(t, ta.sign(t, &session{peer: Peer{Program: "/usr/bin/ssh-keygen"}}, ed, sshsig("git"), 0), "not confirmed")
	if r := ta.asked[0]; r.Kind != crypto.SSHSignSSHSIG || r.Namespace != "git" || r.Program != "/usr/bin/ssh-keygen" ||
		r.Fingerprint != ed.Fingerprint() || r.Comment != "ed@example.org" || r.Forwarded || !r.Unbound {
		t.Fatalf("request %+v", r)
	}
	ta.decide = func(Request) Decision { return Once }
	ta.sign(t, &session{}, ed, sshsig("git"), 0)
	ta.sign(t, &session{}, ed, sshsig("git"), 0)
	if len(ta.asked) != 3 {
		t.Fatalf("asked %d times", len(ta.asked))
	}
	ta.decide = func(Request) Decision { return TenMinutes }
	ta.sign(t, &session{}, ed, sshsig("git"), 0)
	ta.clock.add(ConfirmCache - time.Second)
	if ta.sign(t, &session{}, ed, sshsig("git"), 0) == nil || len(ta.asked) != 4 {
		t.Fatalf("cached confirmation not used: %d", len(ta.asked))
	}
	ta.clock.add(time.Second)
	ta.sign(t, &session{}, ed, sshsig("git"), 0)
	if len(ta.asked) != 5 {
		t.Fatal("expired confirmation used")
	}
	// Forwarded requests never use or fill the cache.
	s := &session{}
	ta.run(t, s, bindFrame(t, host, sid(1), true))
	ta.sign(t, s, ed, sshsig("git"), 0)
	ta.sign(t, s, ed, sshsig("git"), 0)
	if len(ta.asked) != 7 || !ta.asked[6].Forwarded || ta.asked[6].Unbound {
		t.Fatalf("forwarded requests: asked %d", len(ta.asked))
	}
	// A confirmation for a destination does not carry over to a forwarded request to it, and a forwarded one is
	// not remembered for later direct requests.
	ta.Lock()
	ta.load(t, map[string]Policy{"ed": {Confirm: true, Namespaces: []string{"git"}, Forwarding: true}})
	ta.decide = func(Request) Decision { return TenMinutes }
	fw := &session{}
	ta.run(t, fw, bindFrame(t, host, sid(2), true))
	ta.sign(t, fw, ed, sshsig("git"), 0)
	direct := &session{}
	ta.run(t, direct, bindFrame(t, host, sid(3), false))
	ta.sign(t, direct, ed, sshsig("git"), 0)
	ta.sign(t, direct, ed, sshsig("git"), 0)
	ta.sign(t, fw, ed, sshsig("git"), 0)
	if len(ta.asked) != 10 {
		t.Fatalf("forwarded and direct confirmations mixed: asked %d", len(ta.asked))
	}
	// A login without binding needs a confirmation even without the policy asking for one.
	ta.load(t, map[string]Policy{"ed": {}})
	ta.decide = nil
	ta.refused(t, ta.sign(t, &session{}, ed, userauth(sid(1), ed, nil), 0), "not confirmed")
	// Without a confirmer nothing that needs a confirmation is signed.
	tb := New(Config{Now: newClock().now})
	tb.Load([]Key{{Blob: ed.PublicBlob(), Policy: Policy{Confirm: true, Namespaces: []string{"git"}}, Signer: keySigner{k: ed}}})
	if (&testAgent{Agent: tb}).sign(t, &session{}, ed, sshsig("git"), 0) != nil {
		t.Fatal("signed without a confirmer")
	}
	// The agent locks while the dialog is open.
	ta.Lock() // drops the cached confirmation
	ta.load(t, map[string]Policy{"ed": {Confirm: true, Namespaces: []string{"git"}}})
	ta.decide = func(Request) Decision { ta.Lock(); return Once }
	ta.refused(t, ta.sign(t, &session{}, ed, sshsig("git"), 0), "locked")
}

func TestConfirmationQueue(t *testing.T) {
	ed := keys(t)["ed"]
	ta := newTestAgent(t, 0)
	ta.decide = func(Request) Decision { return Once }
	ta.load(t, map[string]Policy{"ed": {Confirm: true, Namespaces: []string{"git"}}})
	ta.waiting = MaxWaiting
	if ta.sign(t, &session{}, ed, sshsig("git"), 0) == nil {
		t.Fatal("the last place in the queue refused")
	}
	ta.waiting = MaxWaiting + 1
	ta.refused(t, ta.sign(t, &session{}, ed, sshsig("git"), 0), "not confirmed")
	ta.waiting = 0
	// A request whose context ends while another dialog is open is refused.
	ta.dialog <- struct{}{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cn := &fakeConn{in: bytes.NewReader(signReq(ed.PublicBlob(), sshsig("git"), 0))}
	noErr(t, ta.serveSession(ctx, cn, &session{}))
	if a := answers(t, cn.out.Bytes()); a[0].typ != msgFailure {
		t.Fatal("waited request signed")
	}
	<-ta.dialog
	if ta.waiting != 0 {
		t.Fatalf("waiting %d", ta.waiting)
	}
}

func TestLoadPrunesCache(t *testing.T) {
	ta := newTestAgent(t, 0)
	ta.decide = func(Request) Decision { return TenMinutes }
	ed := keys(t)["ed"]
	ta.load(t, map[string]Policy{"ed": {Confirm: true, Namespaces: []string{"git"}}, "ec": {}})
	ta.sign(t, &session{}, ed, sshsig("git"), 0)
	ta.load(t, map[string]Policy{"ed": {Confirm: true, Namespaces: []string{"git"}}})
	if len(ta.cache) != 1 {
		t.Fatal("cache of a loaded key dropped")
	}
	ta.load(t, map[string]Policy{"ec": {}})
	if len(ta.cache) != 0 {
		t.Fatal("cache of an unloaded key kept")
	}
	// Fingerprints before and after every real one in byte order are dropped too.
	ta.cache[cacheKey{fp: "SHA256:"}] = ta.clock.now()
	ta.cache[cacheKey{fp: "SHA256:~"}] = ta.clock.now()
	ta.load(t, map[string]Policy{"ec": {}})
	if len(ta.cache) != 0 {
		t.Fatal("cache entries of other fingerprints kept")
	}
}

func TestEvents(t *testing.T) {
	ed, host := keys(t)["ed"], keys(t)["host"]
	ta := newTestAgent(t, 0)
	ta.load(t, map[string]Policy{"ed": {}})
	s := &session{peer: Peer{Program: "/usr/bin/ssh"}}
	ta.run(t, s, bindFrame(t, host, sid(1), false))
	if ta.sign(t, s, ed, userauth(sid(1), ed, host.PublicBlob()), 0) == nil {
		t.Fatal("login refused")
	}
	e := ta.events[len(ta.events)-1]
	if !e.Allowed || e.Reason != "" || e.Kind != crypto.SSHSignUserauth || e.User != "git" ||
		e.Destination != host.Fingerprint() || e.Program != "/usr/bin/ssh" || e.Fingerprint != ed.Fingerprint() ||
		!e.Time.Equal(ta.clock.now()) {
		t.Fatalf("event %+v", e)
	}
}

func TestEffective(t *testing.T) {
	a, b := []byte("a"), []byte("b")
	ha, hb, hca := items.SSHHostRule{Key: a}, items.SSHHostRule{Key: b}, items.SSHHostRule{Key: a, CA: true}
	cases := []struct {
		name string
		l    Local
		r    items.SSHRules
		want Policy
	}{
		{"defaults", Local{}, items.SSHRules{}, Policy{Confirm: true}},
		{"device lowers", Local{NoConfirm: true, Forwarding: true, SHA1: true, Namespaces: []string{"git"}}, items.SSHRules{},
			Policy{Forwarding: true, SHA1: true, Namespaces: []string{"git"}}},
		{"item forces confirmation", Local{NoConfirm: true}, items.SSHRules{Confirm: true}, Policy{Confirm: true}},
		{"namespaces intersect", Local{Namespaces: []string{"git", "file"}}, items.SSHRules{Namespaces: []string{"file", "x"}},
			Policy{Confirm: true, Namespaces: []string{"file"}}},
		{"item namespaces alone add nothing", Local{}, items.SSHRules{Namespaces: []string{"git"}}, Policy{Confirm: true}},
		{"device hosts", Local{Hosts: []items.SSHHostRule{ha}}, items.SSHRules{},
			Policy{Confirm: true, Restricted: true, Hosts: []items.SSHHostRule{ha}}},
		{"item hosts", Local{}, items.SSHRules{Hosts: []items.SSHHostRule{hb}},
			Policy{Confirm: true, Restricted: true, Hosts: []items.SSHHostRule{hb}}},
		{"hosts intersect", Local{Hosts: []items.SSHHostRule{ha, hb, hca}}, items.SSHRules{Hosts: []items.SSHHostRule{hb, {Key: a, CA: true}}},
			Policy{Confirm: true, Restricted: true, Hosts: []items.SSHHostRule{hb, hca}}},
		{"empty intersection", Local{Hosts: []items.SSHHostRule{ha}}, items.SSHRules{Hosts: []items.SSHHostRule{hca}},
			Policy{Confirm: true, Restricted: true}},
	}
	for _, c := range cases {
		got := Effective(c.l, c.r)
		if got.Confirm != c.want.Confirm || got.Forwarding != c.want.Forwarding || got.SHA1 != c.want.SHA1 ||
			got.Restricted != c.want.Restricted || !slices.Equal(got.Namespaces, c.want.Namespaces) ||
			len(got.Hosts) != len(c.want.Hosts) {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
			continue
		}
		for i := range got.Hosts {
			if !bytes.Equal(got.Hosts[i].Key, c.want.Hosts[i].Key) || got.Hosts[i].CA != c.want.Hosts[i].CA {
				t.Errorf("%s: host %d", c.name, i)
			}
		}
	}
}

func TestHostAllowed(t *testing.T) {
	h := crypto.SSHHost{Key: []byte("key"), CA: []byte("ca")}
	plain := crypto.SSHHost{Key: []byte("ca")}
	rules := []items.SSHHostRule{{Key: []byte("ca"), CA: true}}
	if !hostAllowed(rules, h) || hostAllowed(rules, plain) {
		t.Fatal("CA rule")
	}
	rules = []items.SSHHostRule{{Key: []byte("other")}, {Key: []byte("key")}}
	if !hostAllowed(rules, h) || hostAllowed(rules[:1], h) {
		t.Fatal("key rule")
	}
}

func TestCommentAndPrompt(t *testing.T) {
	for c, want := range map[string]bool{"": true, "a b~": true, strings.Repeat("c", MaxComment): true,
		strings.Repeat("c", MaxComment+1): false, "\x1f": false, "\x7f": false, "ü": false} {
		if CommentOK(c) != want {
			t.Errorf("%q: %v", c, !want)
		}
	}
	if identityComment("", "SHA256:x") != "SHA256:x" || identityComment("ok", "f") != "ok" || identityComment("\n", "f") != "f" {
		t.Fatal("identityComment")
	}
	login := Request{Comment: "laptop", Fingerprint: "SHA256:k", Kind: crypto.SSHSignUserauth, User: "root\x1b[2J",
		Destination: "SHA256:h", Program: "/usr/bin/ssh"}
	want := "Allow the SSH key laptop (SHA256:k) to log in as \"root?[2J\" to the host SHA256:h?\nRequested by: /usr/bin/ssh"
	if p := login.Prompt(); p != want {
		t.Fatalf("prompt %q", p)
	}
	unbound := Request{Comment: "k", Fingerprint: "f", Kind: crypto.SSHSignUserauth, User: "u", Unbound: true}
	if p := unbound.Prompt(); !strings.Contains(p, "destination is unknown") || strings.Contains(p, "to the host") ||
		strings.Contains(p, "Requested by") {
		t.Fatalf("unbound prompt %q", p)
	}
	sig := Request{Comment: "k", Fingerprint: "f", Kind: crypto.SSHSignSSHSIG, Namespace: "git", Forwarded: true}
	if p := sig.Prompt(); p != "Allow the SSH key k (f) to sign data in the namespace \"git\"?\nThe request was forwarded from another host." {
		t.Fatalf("signature prompt %q", p)
	}
	if c := Clean(strings.Repeat("x", 200)); len(c) != MaxComment {
		t.Fatalf("clean length %d", len(c))
	}
}

func TestAlgorithm(t *testing.T) {
	cases := []struct {
		typ   string
		flags uint32
		sha1  bool
		want  string
		ok    bool
	}{
		{crypto.SSHTypeEd25519, 0, false, crypto.SSHTypeEd25519, true},
		{crypto.SSHTypeEd25519, 4, false, crypto.SSHTypeEd25519, true},
		{crypto.SSHTypeEd25519, 16, false, "", false},
		{crypto.SSHTypeEd25519Cert, 0, false, crypto.SSHTypeEd25519, true},
		{crypto.SSHTypeEd25519Cert, 16, false, "", false},
		{crypto.SSHTypeRSA, 2, false, crypto.SSHAlgRSASHA256, true},
		{crypto.SSHTypeRSA, 4, false, crypto.SSHAlgRSASHA512, true},
		{crypto.SSHTypeRSA, 0, false, crypto.SSHTypeRSA, false},
		{crypto.SSHTypeRSA, 0, true, crypto.SSHTypeRSA, true},
		{crypto.SSHTypeRSA, 1, true, "", false},
	}
	for _, c := range cases {
		got, ok := algorithm(c.typ, c.flags, c.sha1)
		if ok != c.ok || (ok && got != c.want) {
			t.Errorf("%s %d %v: %q %v", c.typ, c.flags, c.sha1, got, ok)
		}
	}
}

func TestReader(t *testing.T) {
	r := newReader([]byte{5})
	if r.byte1() != 5 || !r.done() {
		t.Fatal("last byte")
	}
	r = newReader([]byte{5, 6})
	if r.byte1() != 5 || r.done() {
		t.Fatal("first of two bytes")
	}
	r = newReader(nil)
	if r.u32() != 0 || r.ok {
		t.Fatal("u32 past the end")
	}
	r = newReader(nil)
	if r.byte1() != 0 || r.ok || r.done() {
		t.Fatal("byte past the end")
	}
	r = newReader([]byte{0, 0, 0, 9, 1, 2})
	if r.str() != nil || r.ok || r.byte1() != 0 {
		t.Fatal("short string")
	}
}
