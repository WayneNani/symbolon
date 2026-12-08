package sshagent

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
)

// clock is a settable test clock.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *clock { return &clock{t: time.Unix(2000, 0)} }

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// fakeConn serves a fixed input and records the output and the deadlines.
type fakeConn struct {
	in        io.Reader
	out       bytes.Buffer
	deadlines []time.Time
	failAt    int // the failAt-th SetDeadline fails (1-based; 0 never)
	writeErr  error
}

var errDeadline = errors.New("deadline failure")

func (c *fakeConn) Read(p []byte) (int, error) { return c.in.Read(p) }

func (c *fakeConn) Write(p []byte) (int, error) {
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	return c.out.Write(p)
}

func (c *fakeConn) SetDeadline(t time.Time) error {
	c.deadlines = append(c.deadlines, t)
	if len(c.deadlines) == c.failAt {
		return errDeadline
	}
	return nil
}

// msg frames a request.
func msg(typ byte, body []byte) []byte { return frame(typ, body) }

func str(b []byte, v []byte) []byte { return appendString(b, v) }

func signReq(blob, data []byte, flags uint32) []byte {
	b := str(str(nil, blob), data)
	return msg(msgSignRequest, binary.BigEndian.AppendUint32(b, flags))
}

func ext(name string, body []byte) []byte {
	return msg(msgExtension, append(str(nil, []byte(name)), body...))
}

func bindBody(host, sid, sig []byte, fwd byte) []byte {
	return append(str(str(str(nil, host), sid), sig), fwd)
}

// answer is one parsed response frame.
type answer struct {
	typ  byte
	body []byte
}

// answers splits the output of a connection into frames.
func answers(t testing.TB, out []byte) []answer {
	t.Helper()
	var list []answer
	for len(out) > 0 {
		if len(out) < 5 {
			t.Fatalf("short frame %x", out)
		}
		n := binary.BigEndian.Uint32(out)
		if int(n)+4 > len(out) {
			t.Fatalf("frame of %d bytes, %d left", n, len(out)-4)
		}
		list = append(list, answer{typ: out[4], body: out[5 : 4+n]})
		out = out[4+n:]
	}
	return list
}

// testAgent is an agent with a test clock, a recording confirmer and log.
type testAgent struct {
	*Agent
	clock   *clock
	events  []Event
	asked   []Request
	decide  func(Request) Decision
	refresh int
	mu      sync.Mutex
}

func (ta *testAgent) Confirm(_ context.Context, r Request) Decision {
	ta.mu.Lock()
	ta.asked = append(ta.asked, r)
	d := ta.decide
	ta.mu.Unlock()
	if d == nil {
		return Deny
	}
	return d(r)
}

func newTestAgent(t testing.TB, lifetime time.Duration) *testAgent {
	t.Helper()
	ta := &testAgent{clock: newClock()}
	ta.Agent = New(Config{Now: ta.clock.now, Confirmer: ta, Lifetime: lifetime,
		Log: func(e Event) {
			ta.mu.Lock()
			defer ta.mu.Unlock()
			ta.events = append(ta.events, e)
		},
		Refresh: func(context.Context) {
			ta.mu.Lock()
			defer ta.mu.Unlock()
			ta.refresh++
		}})
	return ta
}

// run serves one connection with the given frames and returns the answers.
func (ta *testAgent) run(t testing.TB, s *session, frames ...[]byte) []answer {
	t.Helper()
	c := &fakeConn{in: bytes.NewReader(bytes.Join(frames, nil))}
	if s == nil {
		s = &session{}
	}
	if err := ta.serveSession(context.Background(), c, s); err != nil {
		t.Fatalf("serve: %v", err)
	}
	return answers(t, c.out.Bytes())
}

// serveSession is Serve with a given session (so tests can continue a connection).
func (a *Agent) serveSession(ctx context.Context, c Conn, s *session) error {
	for {
		m, err := a.read(c)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := a.write(c, a.handle(ctx, s, m)); err != nil {
			return err
		}
	}
}

// keySigner adapts a crypto.SSHKey to Signer.
type keySigner struct {
	k   *crypto.SSHKey
	err error
}

func (s keySigner) Sign(data []byte, alg string) ([]byte, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.k.Sign(data, alg)
}

var (
	keysOnce sync.Once
	testKeys map[string]*crypto.SSHKey
)

// keys returns generated test keys: "ed", "ed2", "host", "host2", "ca" (Ed25519), "ec" (ECDSA), "rsa" (RSA 4096).
func keys(t testing.TB) map[string]*crypto.SSHKey {
	t.Helper()
	keysOnce.Do(func() {
		testKeys = map[string]*crypto.SSHKey{}
		for name, kind := range map[string]string{"ed": crypto.SSHKindEd25519, "ed2": crypto.SSHKindEd25519,
			"host": crypto.SSHKindEd25519, "host2": crypto.SSHKindEd25519, "ec": crypto.SSHKindECDSA,
			"rsa": crypto.SSHKindRSA} {
			k, err := crypto.GenerateSSHKey(kind)
			if err != nil {
				panic(err)
			}
			testKeys[name] = k
		}
	})
	return testKeys
}

// bindFrame returns a valid session-bind of host for sid.
func bindFrame(t testing.TB, host *crypto.SSHKey, sid []byte, fwd bool) []byte {
	t.Helper()
	sig, err := host.Sign(sid, host.Type())
	if err != nil {
		t.Fatal(err)
	}
	f := byte(0)
	if fwd {
		f = 1
	}
	return ext(extSessionBind, bindBody(host.PublicBlob(), sid, sig, f))
}

// userauth builds userauth sign data for the user git.
func userauth(sid []byte, key *crypto.SSHKey, host []byte) []byte {
	return userauthAs(sid, "git", key, host)
}

// userauthAs builds userauth sign data for a user of the caller's choice.
func userauthAs(sid []byte, user string, key *crypto.SSHKey, host []byte) []byte {
	method := "publickey"
	if host != nil {
		method = "publickey-hostbound-v00@openssh.com"
	}
	b := str(nil, sid)
	b = append(b, 50)
	b = str(b, []byte(user))
	b = str(b, []byte("ssh-connection"))
	b = str(b, []byte(method))
	b = append(b, 1)
	b = str(b, []byte(key.Type()))
	b = str(b, key.PublicBlob())
	if host != nil {
		b = str(b, host)
	}
	return b
}

// sshsig builds SSHSIG sign data.
func sshsig(ns string) []byte {
	b := []byte("SSHSIG")
	b = str(b, []byte(ns))
	b = str(b, nil)
	b = str(b, []byte("sha512"))
	return str(b, make([]byte, 64))
}

func sid(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func noErr(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
