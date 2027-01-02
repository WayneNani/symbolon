package browserext

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
)

const firefox = "symbolon@symbolon.space"

// pair runs a whole pairing between a client and the app's side and returns id and key.
func pair(t *testing.T, caller string) ([]byte, crypto.Secret) {
	t.Helper()
	cp, commit := NewClientPairing(caller)
	ap, keys := StartPairing(caller, commit)
	reveal, codeE, err := cp.Keys(keys)
	if err != nil {
		t.Fatal(err)
	}
	pend, err := ap.Reveal(reveal)
	if err != nil {
		t.Fatal(err)
	}
	if !pend.Check(codeE) || pend.Check("00000000x") || pend.Caller != caller {
		t.Fatal("code_e")
	}
	id := NewID()
	done, err := pend.Done(id)
	if err != nil {
		t.Fatal(err)
	}
	gotID, key, err := cp.Done(done, pend.CodeA())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotID, id) || !bytes.Equal(key, pend.Key()) {
		t.Fatal("pairing differs")
	}
	return id, key
}

func TestPairing(t *testing.T) {
	pair(t, firefox)
	cp, commit := NewClientPairing(firefox)
	ap, keys := StartPairing(firefox, commit)
	if _, _, err := cp.Keys(Outer{T: TPairDone}); !errors.Is(err, ErrMessage) {
		t.Error("keys of another type")
	}
	if _, _, err := cp.Done(Outer{T: TPairDone}, ""); !errors.Is(err, ErrPairing) {
		t.Error("done before keys")
	}
	if _, _, err := cp.Keys(Outer{T: TPairKeys, PK: make([]byte, 32), Nonce: rep(1, 32)}); !errors.Is(err, ErrCommit) {
		t.Errorf("small-order app key: %v", err)
	}
	if _, _, err := cp.Keys(Outer{T: TPairKeys, PK: rep(1, 31), Nonce: rep(1, 32)}); !errors.Is(err, ErrMessage) {
		t.Errorf("short app key: %v", err)
	}
	reveal, _, err := cp.Keys(keys)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ap.Reveal(Outer{T: TPairCommit}); !errors.Is(err, ErrMessage) {
		t.Error("reveal of another type")
	}
	if _, err := ap.Reveal(Outer{T: TPairReveal, PK: reveal.PK, Nonce: rep(1, 32)}); !errors.Is(err, ErrCommit) {
		t.Error("reveal that does not open the commitment")
	}
	if _, err := ap.Reveal(Outer{T: TPairReveal, PK: reveal.PK[:31], Nonce: reveal.Nonce}); !errors.Is(err, ErrMessage) {
		t.Error("short reveal")
	}
	// A commitment to a small-order key opens, but the pairing is refused.
	zero, n := make([]byte, 32), rep(2, 32)
	c, _ := crypto.ExtCommit(zero, n)
	bad, _ := StartPairing(firefox, Outer{T: TPairCommit, Commit: c})
	if _, err := bad.Reveal(Outer{T: TPairReveal, PK: zero, Nonce: n}); !errors.Is(err, ErrCommit) {
		t.Errorf("small-order extension key: %v", err)
	}
	// Another caller on the app's side gives another transcript: the codes do not match.
	other, keys2 := StartPairing("chrome-extension://"+string(bytes.Repeat([]byte{'a'}, 32))+"/", commit)
	_, codeE, _ := cp.Keys(keys2)
	pend, err := other.Reveal(reveal)
	if err != nil {
		t.Fatal(err)
	}
	if pend.Check(codeE) {
		t.Error("a changed caller kept the code")
	}
	pend, _ = ap.Reveal(reveal)
	done, _ := pend.Done(NewID())
	if _, _, err := cp.Done(done, pend.CodeA()); !errors.Is(err, ErrPairing) {
		t.Error("pair-done of another transcript accepted")
	}
	if _, err := pend.Done(rep(1, 3)); !errors.Is(err, ErrMessage) {
		t.Error("short id")
	}
	if _, _, err := cp.Done(Outer{T: TPairKeys}, ""); !errors.Is(err, ErrMessage) {
		t.Error("done of another type")
	}
	if _, err := pending("", nil, crypto.GenerateExtKey(), nil, nil, nil, nil, nil); !errors.Is(err, ErrMessage) {
		t.Error("pending without a transcript")
	}
}

func TestPairingWrongCodeA(t *testing.T) {
	cp, commit := NewClientPairing(firefox)
	ap, keys := StartPairing(firefox, commit)
	reveal, _, _ := cp.Keys(keys)
	pend, _ := ap.Reveal(reveal)
	done, _ := pend.Done(NewID())
	if _, _, err := cp.Done(done, "000000x"); !errors.Is(err, ErrPairing) {
		t.Error("wrong code_a accepted")
	}
	// A squatter that answers the extension itself (finding F4): it can produce a valid pair-done, but not the
	// code_a the real app would show for the extension's transcript, because the user types only what the app shows.
	squat, keys3 := StartPairing(firefox, commit)
	cp2, _ := NewClientPairing(firefox)
	cp2.commit, cp2.key, cp2.nonce = cp.commit, cp.key, cp.nonce
	reveal3, _, _ := cp2.Keys(keys3)
	sp, _ := squat.Reveal(reveal3)
	sdone, _ := sp.Done(NewID())
	if _, _, err := cp2.Done(sdone, pend.CodeA()); !errors.Is(err, ErrPairing) {
		t.Error("the real app's code_a completed a squatter's pairing")
	}
}

func TestSession(t *testing.T) {
	id, key := pair(t, firefox)
	cs, hello := NewClientSession(id, key, firefox)
	if _, err := cs.Request(Request{Op: OpStatus}); err == nil {
		t.Error("request before the session keys")
	}
	ss, ok, err := AcceptHello(hello, key, firefox)
	if err != nil {
		t.Fatal(err)
	}
	if err := cs.Accept(Outer{T: TRes}); !errors.Is(err, ErrMessage) {
		t.Error("accept of another type")
	}
	if err := cs.Accept(Outer{T: THelloOK, Nonce: rep(1, 3)}); !errors.Is(err, ErrMessage) {
		t.Error("short nonce")
	}
	if err := cs.Accept(ok); err != nil {
		t.Fatal(err)
	}
	req1, _ := cs.Request(Request{Op: OpCandidates, Origin: "https://example.org"})
	r, err := ss.Open(req1)
	if err != nil || r.Op != OpCandidates {
		t.Fatalf("open: %v", err)
	}
	if _, err := ss.Open(req1); !errors.Is(err, ErrCounter) {
		t.Error("replayed request accepted")
	}
	res, err := ss.Seal(EmptyAnswer())
	if err != nil {
		t.Fatal(err)
	}
	if b, err := cs.Answer(res); err != nil || string(b) != `{"ok":{}}` {
		t.Fatalf("answer %s %v", b, err)
	}
	if _, err := ss.Seal(make([]byte, MaxAnswer+1)); !errors.Is(err, ErrMessage) {
		t.Error("oversized answer")
	}
	req2, _ := cs.Request(Request{Op: OpStatus})
	req3, _ := cs.Request(Request{Op: OpStatus})
	if _, err := ss.Open(req3); !errors.Is(err, ErrCounter) {
		t.Error("skipped counter accepted")
	}
	if _, err := ss.Open(Outer{T: TRes, C: 2}); !errors.Is(err, ErrMessage) {
		t.Error("res as request")
	}
	tampered := req2
	tampered.Box = append([]byte{}, req2.Box...)
	tampered.Box[20] ^= 1
	if _, err := ss.Open(tampered); !errors.Is(err, ErrBox) {
		t.Error("tampered box")
	}
	if _, err := cs.Answer(Outer{T: TReq}); !errors.Is(err, ErrMessage) {
		t.Error("answer of another type")
	}
	if _, err := cs.Answer(res); !errors.Is(err, ErrCounter) {
		t.Error("old answer accepted")
	}
	if _, err := cs.Answer(Outer{T: TRes, C: 3, Box: res.Box}); !errors.Is(err, ErrBox) {
		t.Error("answer box of another counter")
	}
	// A request of another session (same pairing) does not open.
	ss2, _, _ := AcceptHello(hello, key, firefox)
	if _, err := ss2.Open(req1); !errors.Is(err, ErrBox) {
		t.Error("request replayed into another session")
	}
	// A request whose content is outside the schema.
	box, _ := crypto.ExtSeal(cs.e2a, crypto.ExtRequest, id, 2, []byte(`{"op":"x"}`))
	if _, err := ss.Open(Outer{T: TReq, C: 2, Box: box}); !errors.Is(err, ErrMessage) {
		t.Error("invalid request content")
	}
	if _, _, err := AcceptHello(hello, key[:5], firefox); !errors.Is(err, ErrMessage) {
		t.Error("hello with a broken key")
	}
	bad := &Session{id: id, a2e: key[:3]}
	if _, err := bad.Seal(nil); err == nil {
		t.Error("seal with a broken key")
	}
	ss.Wipe()
	if !bytes.Equal(ss.e2a, make([]byte, 32)) {
		t.Error("wipe")
	}
}

func TestLimiter(t *testing.T) {
	t0 := time.Unix(1000, 0)
	l := NewLimiter(Window{2, time.Minute}, Window{3, time.Hour})
	first, second := l.Allow(t0), l.Allow(t0)
	if !first || !second || l.Allow(t0.Add(59*time.Second)) {
		t.Fatal("minute window")
	}
	if !l.Allow(t0.Add(time.Minute)) || l.Allow(t0.Add(2*time.Minute)) {
		t.Fatal("hour window")
	}
	if !l.Allow(t0.Add(time.Hour)) {
		t.Fatal("after an hour")
	}
	d := NewLimiter(DenialWindows...)
	for range 3 {
		if d.Full(t0) {
			t.Fatal("full too early")
		}
		d.Add(t0)
	}
	if !d.Full(t0.Add(9*time.Minute)) || d.Full(t0.Add(10*time.Minute)) {
		t.Fatal("denials")
	}
	if len(SecretWindows) != 2 || len(CandidateWindows) != 1 || len(WriteWindows) != 1 {
		t.Fatal("windows")
	}
}

func TestStrictTypesAndBounds(t *testing.T) {
	cp, commit := NewClientPairing(firefox)
	ap, keys := StartPairing(firefox, commit)
	if _, _, err := cp.Keys(Outer{T: TPairReveal, PK: keys.PK, Nonce: keys.Nonce}); !errors.Is(err, ErrMessage) {
		t.Error("pair-keys under another type")
	}
	reveal, _, _ := cp.Keys(keys)
	if _, err := ap.Reveal(Outer{T: TPairKeys, PK: reveal.PK, Nonce: reveal.Nonce}); !errors.Is(err, ErrMessage) {
		t.Error("pair-reveal under another type")
	}
	pend, _ := ap.Reveal(reveal)
	done, _ := pend.Done(NewID())
	bad := done
	bad.MAC = append([]byte{}, done.MAC...)
	bad.MAC[0] ^= 1
	if _, _, err := cp.Done(bad, pend.CodeA()); !errors.Is(err, ErrPairing) {
		t.Error("pair-done with a wrong MAC and the right code_a")
	}
	if bytes.Equal(NewID(), NewID()) || bytes.Equal(nonce(), nonce()) {
		t.Error("ids and nonces repeat")
	}
	id, key, _ := cp.Done(done, pend.CodeA())
	cs, hello := NewClientSession(id, key, firefox)
	ss, ok, _ := AcceptHello(hello, key, firefox)
	if err := cs.Accept(Outer{T: TRes, Nonce: ok.Nonce}); !errors.Is(err, ErrMessage) {
		t.Error("hello-ok under another type")
	}
	_ = cs.Accept(ok)
	req, _ := cs.Request(Request{Op: OpStatus})
	_, _ = ss.Open(req)
	if _, err := ss.Seal(make([]byte, MaxAnswer)); err != nil {
		t.Errorf("answer of exactly MaxAnswer: %v", err)
	}
	res, _ := ss.Seal(EmptyAnswer())
	if _, err := cs.Answer(Outer{T: TRes, C: 2, Box: res.Box}); !errors.Is(err, ErrCounter) {
		t.Error("answer of a later counter")
	}
	ss.Wipe()
	if !bytes.Equal(ss.a2e, make([]byte, 32)) {
		t.Error("wipe of a2e")
	}
}

func TestLimiterBounds(t *testing.T) {
	t0 := time.Unix(1000, 0)
	// count: an event exactly d old is outside the window; an older one too.
	l := NewLimiter(Window{1, time.Minute}, Window{5, time.Hour})
	l.Add(t0)
	if !l.Full(t0.Add(59*time.Second)) || l.Full(t0.Add(time.Minute)) || l.Full(t0.Add(2*time.Minute)) {
		t.Fatal("minute window boundary")
	}
	// Full counts recorded events beyond the limit (denials are added without a check).
	d := NewLimiter(Window{3, time.Minute})
	for range 4 {
		d.Add(t0)
	}
	if !d.Full(t0) {
		t.Fatal("over-full window")
	}
	if d.Idle(t0.Add(59*time.Second)) || !d.Idle(t0.Add(time.Minute)) {
		t.Fatal("idle")
	}
	// drop forgets events at or beyond the longest window.
	l.Add(t0.Add(30 * time.Minute))
	l.Full(t0.Add(time.Hour))
	if len(l.times) != 1 {
		t.Fatalf("%d events kept", len(l.times))
	}
	l.Full(t0.Add(3 * time.Hour))
	if len(l.times) != 0 {
		t.Fatalf("%d events kept after three hours", len(l.times))
	}
}
