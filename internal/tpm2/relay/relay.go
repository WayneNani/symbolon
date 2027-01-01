// Package relay lets the sandboxed desktop app use the TPM for its key store and for nothing else (spec/07 KS-25). The
// device broker (spec/27) opens the TPM and serves one connection with Serve; the app sends its commands over the other
// end with Conn. Serve passes only the commands that internal/tpm2 sends, on objects and sessions of that connection.
package relay

import (
	"bytes"
	"encoding/binary"
	"errors"
	"maps"
	"net"
	"os"
	"syscall"
	"time"

	gotpm "github.com/google/go-tpm/tpm2"

	"github.com/WayneNani/symbolon/internal/tpm2"
)

// Lifetime ends a connection, however busy it is: creating or opening a device key takes seconds.
const Lifetime = 2 * time.Minute

// ErrRefused: a command is not one that the key store needs. It ends the connection.
var ErrRefused = errors.New("relay: TPM command refused")

const (
	header      = 10         // tag, size, command code or response code
	firstObject = 0x80000000 // the handles below it that a command creates are sessions
)

// filter passes the commands of KS-25 to the TPM.
type filter struct {
	tpm tpm2.Transport
	// handles are the objects and sessions this connection created and still has.
	handles map[uint32]bool
}

func (f *filter) Send(cmd []byte) ([]byte, error) {
	if !f.allowed(cmd) {
		return nil, ErrRefused
	}
	resp, err := f.tpm.Send(cmd)
	if err != nil {
		return nil, err
	}
	f.track(code(cmd), cmd, resp)
	return resp, nil
}

func code(cmd []byte) gotpm.TPMCC { return gotpm.TPMCC(binary.BigEndian.Uint32(cmd[6:])) }

// allowed is the allow-list of KS-25. What a command authorizes besides its handles is the TPM's business: nothing here
// takes an authorization that the caller does not have.
func (f *filter) allowed(cmd []byte) bool {
	if len(cmd) < header+4 || int64(binary.BigEndian.Uint32(cmd[2:])) != int64(len(cmd)) {
		return false
	}
	first, rest := binary.BigEndian.Uint32(cmd[header:]), cmd[header+4:]
	switch code(cmd) {
	case gotpm.TPMCCGetCapability:
		return first == uint32(gotpm.TPMCapTPMProperties)
	case gotpm.TPMCCCreatePrimary:
		return bytes.Equal(cmd, tpm2.StorageKeyCommand())
	case gotpm.TPMCCStartAuthSession: // salted with a key of this connection, bound to nothing
		return f.handles[first] && bytes.HasPrefix(rest, binary.BigEndian.AppendUint32(nil, uint32(gotpm.TPMRHNull)))
	case gotpm.TPMCCCreate, gotpm.TPMCCLoad, gotpm.TPMCCUnseal, gotpm.TPMCCPolicyAuthValue, gotpm.TPMCCPolicyCommandCode,
		gotpm.TPMCCFlushContext:
		return f.handles[first]
	default:
		return false
	}
}

// track keeps the handle that a command created and forgets the one it flushed. It also forgets every session once a command
// with an authorization succeeded: the TPM frees a one-time session then and gives its handle to the next caller, maybe another
// program, while the resource manager keeps only objects apart. The key store uses each session for one command.
func (f *filter) track(cc gotpm.TPMCC, cmd, resp []byte) {
	if len(resp) < header || binary.BigEndian.Uint32(resp[6:]) != 0 {
		return
	}
	if binary.BigEndian.Uint16(cmd) == uint16(gotpm.TPMSTSessions) {
		maps.DeleteFunc(f.handles, func(h uint32, _ bool) bool { return h < firstObject })
	}
	switch cc {
	case gotpm.TPMCCCreatePrimary, gotpm.TPMCCLoad, gotpm.TPMCCStartAuthSession:
		if len(resp) >= header+4 {
			f.handles[binary.BigEndian.Uint32(resp[header:])] = true
		}
	case gotpm.TPMCCFlushContext:
		delete(f.handles, binary.BigEndian.Uint32(cmd[header:]))
	default: // creates and ends nothing
	}
}

// Serve relays the commands from c to tpm until c ends, Lifetime is over or a command is refused. tpm is a descriptor of
// its own for c: the kernel's resource manager keeps the objects of descriptors apart and drops them with it.
func Serve(c net.Conn, tpm tpm2.Transport) error {
	f := &filter{tpm: tpm, handles: map[uint32]bool{}}
	_ = c.SetDeadline(time.Now().Add(Lifetime)) // a socket takes deadlines
	buf := make([]byte, tpm2.MaxResponse+1)     // one byte more than any command: a longer one fails its size check
	for {
		n, err := c.Read(buf)
		if err != nil {
			return err
		}
		resp, err := f.Send(buf[:n])
		if err != nil {
			return err
		}
		if _, err := c.Write(resp); err != nil {
			return err
		}
	}
}

// Pair returns a connection for Serve and the descriptor of its other end for the app. Each packet is one command or
// response.
func Pair() (net.Conn, *os.File, error) {
	// Without SOCK_CLOEXEC, which macOS lacks: the lock keeps a fork from inheriting the descriptors.
	syscall.ForkLock.RLock()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_SEQPACKET, 0)
	if err == nil {
		syscall.CloseOnExec(fds[0])
		syscall.CloseOnExec(fds[1])
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, nil, err
	}
	ours, theirs := os.NewFile(uintptr(fds[0]), "tpm-relay"), os.NewFile(uintptr(fds[1]), "tpm-client")
	c, err := net.FileConn(ours)
	_ = ours.Close() // FileConn has a copy
	if err != nil {
		_ = theirs.Close()
		return nil, nil, err
	}
	return c, theirs, nil
}

// Conn is the app's end: a tpm2.Transport.
type Conn struct{ c net.Conn }

// NewConn takes over the descriptor f that the broker handed over.
func NewConn(f *os.File) (*Conn, error) {
	c, err := net.FileConn(f) // refuses whatever is no socket
	_ = f.Close()
	if err != nil {
		return nil, err
	}
	return &Conn{c}, c.SetDeadline(time.Now().Add(Lifetime))
}

// Send sends one command and returns the TPM's response. Once the relay refused a command every Send fails.
func (c *Conn) Send(cmd []byte) ([]byte, error) {
	if _, err := c.c.Write(cmd); err != nil {
		return nil, err
	}
	buf := make([]byte, tpm2.MaxResponse+1)
	n, err := c.c.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// Close ends the connection; the relay then closes its TPM descriptor.
func (c *Conn) Close() error { return c.c.Close() }
