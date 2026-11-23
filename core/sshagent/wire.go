package sshagent

import "encoding/binary"

// Message types of the agent protocol (draft-ietf-sshm-ssh-agent) that this agent reads or writes.
const (
	msgFailure           = 5
	msgSuccess           = 6
	msgRequestIdentities = 11
	msgIdentitiesAnswer  = 12
	msgSignRequest       = 13
	msgSignResponse      = 14
	msgExtension         = 27
	msgExtensionFailure  = 28
)

// Extension names (SA-9).
const (
	extSessionBind = "session-bind@openssh.com"
	extQuery       = "query"
	// ExtSymbolon is the marker by which a client recognises a Symbolon agent in the answer to query (2.12).
	ExtSymbolon = "symbolon@symbolon.tools"
)

// MaxMessage bounds one message (type and body) before it is read (SA-9).
const MaxMessage = 256 << 10

// reader reads the SSH wire encoding: uint32, byte, string. A read past the end marks it failed.
type reader struct {
	b  []byte
	ok bool
}

func newReader(b []byte) *reader { return &reader{b: b, ok: true} }

func (r *reader) u32() uint32 {
	if len(r.b) < 4 {
		r.fail()
		return 0
	}
	v := binary.BigEndian.Uint32(r.b)
	r.b = r.b[4:]
	return v
}

func (r *reader) byte1() byte {
	if len(r.b) < 1 {
		r.fail()
		return 0
	}
	v := r.b[0]
	r.b = r.b[1:]
	return v
}

func (r *reader) str() []byte {
	n := r.u32()
	if uint64(n) > uint64(len(r.b)) {
		r.fail()
		return nil
	}
	v := r.b[:n:n]
	r.b = r.b[n:]
	return v
}

func (r *reader) fail() {
	r.ok = false
	r.b = nil
}

// done reports whether every read succeeded and nothing is left.
func (r *reader) done() bool {
	if !r.ok {
		return false
	}
	return len(r.b) == 0
}

// appendString appends the SSH string encoding of v.
func appendString(b, v []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(v))) //nolint:gosec // G115: values are below MaxMessage
	return append(b, v...)
}

// frame returns a complete message: length, type, body.
func frame(typ byte, body []byte) []byte {
	b := binary.BigEndian.AppendUint32(nil, uint32(len(body)+1)) //nolint:gosec // G115: answers are small
	b = append(b, typ)
	return append(b, body...)
}

// QueryRequest returns the request of the query extension. A client sends it to recognise a Symbolon agent at a
// socket (2.12: the CLI does not start a second agent next to the desktop app's).
func QueryRequest() []byte { return frame(msgExtension, appendString(nil, []byte(extQuery))) }

// IsSymbolon reports whether msg, one answer without its length (type and body), is a successful query answer that
// names ExtSymbolon. Any malformed answer is false.
func IsSymbolon(msg []byte) bool {
	r := newReader(msg)
	if r.byte1() != msgSuccess {
		return false
	}
	found := false
	for len(r.b) > 0 {
		if string(r.str()) == ExtSymbolon {
			found = true
		}
	}
	if !r.ok {
		return false
	}
	return found
}
