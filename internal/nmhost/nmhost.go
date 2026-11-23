// Package nmhost is the native-messaging host of the browser extension (spec/14 §2, BX-2…BX-6): it reads the
// browser's length-prefixed JSON messages from stdin, checks each against the outer schema of the extension's
// direction (core/browserext) and forwards it as a frame to the desktop app's socket; frames from the app are
// checked against the app's direction and written to stdout. It holds no key and keeps no state besides the two
// streams: the content is end-to-end between extension and app (BX-14). cmd/symbolon-nm is its program.
package nmhost

import (
	"encoding/binary"
	"errors"
	"io"

	"github.com/WayneNani/symbolon/core/browserext"
)

// ErrFrame reports a length outside 1…MaxFrame (checked before the body is read).
var ErrFrame = errors.New("nmhost: frame length out of range")

// ReadFrame reads one message: a uint32 length in byte order o, then the body.
func ReadFrame(r io.Reader, o binary.ByteOrder) ([]byte, error) {
	var h [4]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	n := o.Uint32(h[:])
	if n == 0 {
		return nil, ErrFrame
	}
	if n > browserext.MaxFrame {
		return nil, ErrFrame
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, io.ErrUnexpectedEOF
	}
	return b, nil
}

// WriteFrame writes one message with a uint32 length in byte order o. A body outside 1…MaxFrame is ErrFrame.
func WriteFrame(w io.Writer, o binary.ByteOrder, b []byte) error {
	if len(b) == 0 {
		return ErrFrame
	}
	if len(b) > browserext.MaxFrame {
		return ErrFrame
	}
	out := make([]byte, 4, 4+len(b))
	o.PutUint32(out, uint32(len(b))) //nolint:gosec // G115: at most MaxFrame
	_, err := w.Write(append(out, b...))
	return err
}

// Exit statuses of Run.
const (
	ExitOK    = 0 // the browser or the app closed its side
	ExitError = 1 // a bad caller, a message outside the schema, a broken stream
)

// Host is one run of the host.
type Host struct {
	// Args are the command-line arguments without the program name (BX-3).
	Args []string
	// Browser is the display name of the browser (its program, best effort) sent in attach.
	Browser string
	// In and Out are the browser's streams (stdin, stdout); their byte order is the platform's (BX-2).
	In  io.Reader
	Out io.Writer
	// Order is the byte order of the native-messaging lengths, binary.NativeEndian in the program.
	Order binary.ByteOrder
	// Dial connects to the app's socket (agentsock.Dial: private directory, peer of the own user).
	Dial func() (io.ReadWriteCloser, error)
}

// Run relays until either side closes or breaks the protocol and returns the exit status.
func (h Host) Run() int {
	caller, err := browserext.CallerFromArgs(h.Args)
	if err != nil {
		return ExitError
	}
	conn, err := h.Dial()
	if err != nil {
		return h.noApp()
	}
	defer func() { _ = conn.Close() }()
	attach := browserext.Outer{T: browserext.TAttach, Caller: caller, Browser: h.Browser}.Marshal()
	if err := WriteFrame(conn, binary.BigEndian, attach); err != nil {
		return ExitError
	}
	up := make(chan int, 1)
	go func() {
		up <- relay(h.In, h.Order, conn, binary.BigEndian, browserext.ParseFromExtension)
		_ = conn.Close() // ends the app's side, and so the loop below
	}()
	down := relay(conn, binary.BigEndian, h.Out, h.Order, browserext.ParseFromApp)
	_ = conn.Close()
	select {
	case s := <-up: // the browser's side ended first and closed the connection: its status is the cause
		return s
	default:
		return down // the browser's stdin stays open; the browser ends the process when it closes the port
	}
}

// noApp answers the first message of the extension with the error no-app (BX-6).
func (h Host) noApp() int {
	b, err := ReadFrame(h.In, h.Order)
	if err != nil {
		return ExitOK
	}
	if _, err := browserext.ParseFromExtension(b); err != nil {
		return ExitError
	}
	_ = WriteFrame(h.Out, h.Order, browserext.ErrorMessage(browserext.CodeNoApp).Marshal())
	return ExitOK
}

// relay copies messages from r to w after checking each with parse; it returns ExitOK when r ends cleanly and
// ExitError on anything else.
func relay(r io.Reader, ro binary.ByteOrder, w io.Writer, wo binary.ByteOrder, parse func([]byte) (browserext.Outer, error)) int {
	for {
		b, err := ReadFrame(r, ro)
		if errors.Is(err, io.EOF) {
			return ExitOK
		}
		if err != nil {
			return ExitError
		}
		if _, err := parse(b); err != nil {
			return ExitError
		}
		if err := WriteFrame(w, wo, b); err != nil {
			return ExitError
		}
	}
}
