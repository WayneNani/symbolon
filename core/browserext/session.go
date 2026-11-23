package browserext

import (
	"crypto/rand"

	"github.com/WayneNani/symbolon/core/crypto"
)

// nonce returns a fresh 32-byte nonce. crypto/rand never fails since Go 1.24.
func nonce() []byte {
	b := make([]byte, crypto.ExtNonceSize)
	_, _ = rand.Read(b)
	return b
}

// NewID returns a fresh pairing id.
func NewID() []byte {
	b := make([]byte, crypto.ExtIDSize)
	_, _ = rand.Read(b)
	return b
}

// Session is the app's side of one session (BX-14, BX-15): it opens requests in counter order and seals the answer
// to the last one.
type Session struct {
	id       []byte
	e2a, a2e crypto.Secret
	last     uint64
}

// AcceptHello answers a hello of a known pairing: it returns the session and the hello-ok message with a fresh
// nonce. key and caller are those of the stored pairing.
func AcceptHello(hello Outer, key crypto.Secret, caller string) (*Session, Outer, error) {
	na := nonce()
	e2a, a2e, err := crypto.ExtSessionKeys(key, hello.ID, caller, hello.Nonce, na)
	if err != nil {
		return nil, Outer{}, ErrMessage
	}
	return &Session{id: hello.ID, e2a: e2a, a2e: a2e}, Outer{T: THelloOK, Nonce: na}, nil
}

// Open opens the next request: its counter must be the previous one plus one (ErrCounter), its box must open
// (ErrBox) and its content must be a valid request (ErrMessage).
func (s *Session) Open(m Outer) (Request, error) {
	if m.T != TReq {
		return Request{}, ErrMessage
	}
	if m.C != s.last+1 {
		return Request{}, ErrCounter
	}
	pt, err := crypto.ExtOpen(s.e2a, crypto.ExtRequest, s.id, m.C, m.Box)
	if err != nil {
		return Request{}, ErrBox
	}
	r, err := ParseRequest(pt)
	if err != nil {
		return Request{}, err
	}
	s.last = m.C
	return r, nil
}

// Seal returns the res message with an answer to the last request opened. An answer above MaxAnswer is
// ErrMessage.
func (s *Session) Seal(answer []byte) (Outer, error) {
	if len(answer) > MaxAnswer {
		return Outer{}, ErrMessage
	}
	box, err := crypto.ExtSeal(s.a2e, crypto.ExtResponse, s.id, s.last, answer)
	if err != nil {
		return Outer{}, err
	}
	return Outer{T: TRes, C: s.last, Box: box}, nil
}

// Wipe drops the session keys.
func (s *Session) Wipe() {
	s.e2a.Wipe()
	s.a2e.Wipe()
}

// ClientSession is the extension's side of a session (the extension's own code is TypeScript; this one serves the
// tests and the harness).
type ClientSession struct {
	id       []byte
	caller   string
	key      crypto.Secret
	ne       []byte
	e2a, a2e crypto.Secret
	c        uint64
}

// NewClientSession starts a session of a pairing and returns the hello message.
func NewClientSession(id []byte, key crypto.Secret, caller string) (*ClientSession, Outer) {
	ne := nonce()
	return &ClientSession{id: id, key: key, caller: caller, ne: ne}, Outer{T: THello, ID: id, Nonce: ne}
}

// Accept takes the app's hello-ok and derives the session keys.
func (c *ClientSession) Accept(m Outer) error {
	if m.T != THelloOK {
		return ErrMessage
	}
	e2a, a2e, err := crypto.ExtSessionKeys(c.key, c.id, c.caller, c.ne, m.Nonce)
	if err != nil {
		return ErrMessage
	}
	c.e2a, c.a2e = e2a, a2e
	return nil
}

// Request returns the req message of the next request.
func (c *ClientSession) Request(r Request) (Outer, error) {
	box, err := crypto.ExtSeal(c.e2a, crypto.ExtRequest, c.id, c.c+1, r.Marshal())
	if err != nil {
		return Outer{}, err // before Accept
	}
	c.c++
	return Outer{T: TReq, C: c.c, Box: box}, nil
}

// Answer opens the answer to the last request.
func (c *ClientSession) Answer(m Outer) ([]byte, error) {
	if m.T != TRes {
		return nil, ErrMessage
	}
	if m.C != c.c {
		return nil, ErrCounter
	}
	pt, err := crypto.ExtOpen(c.a2e, crypto.ExtResponse, c.id, m.C, m.Box)
	if err != nil {
		return nil, ErrBox
	}
	return pt, nil
}
