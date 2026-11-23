package nmhost

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/browserext"
)

const caller = "symbolon@symbolon.tools"

var args = []string{"/home/u/.mozilla/native-messaging-hosts/tools.symbolon.nm.json", caller}

func frame(o binary.ByteOrder, b []byte) []byte {
	h := make([]byte, 4)
	o.PutUint32(h, uint32(len(b)))
	return append(h, b...)
}

func hello() []byte {
	return browserext.Outer{T: browserext.THello, ID: bytes.Repeat([]byte{1}, 16), Nonce: bytes.Repeat([]byte{2}, 32)}.Marshal()
}

func helloOK() []byte {
	return browserext.Outer{T: browserext.THelloOK, Nonce: bytes.Repeat([]byte{3}, 32)}.Marshal()
}

func TestReadFrame(t *testing.T) {
	le := binary.LittleEndian
	b, err := ReadFrame(bytes.NewReader(frame(le, []byte("{}"))), le)
	if err != nil || string(b) != "{}" {
		t.Fatalf("%q %v", b, err)
	}
	max := bytes.Repeat([]byte{'a'}, browserext.MaxFrame)
	if b, err := ReadFrame(bytes.NewReader(frame(le, max)), le); err != nil || len(b) != browserext.MaxFrame {
		t.Fatalf("largest frame: %v", err)
	}
	cases := []struct {
		name string
		in   []byte
		want error
	}{
		{"empty stream", nil, io.EOF},
		{"short header", []byte{1, 0}, io.ErrUnexpectedEOF},
		{"zero length", []byte{0, 0, 0, 0}, ErrFrame},
		{"over the limit, body never sent", frame(le, make([]byte, browserext.MaxFrame+1))[:4], ErrFrame},
		{"huge length", []byte{0xff, 0xff, 0xff, 0xff}, ErrFrame},
		{"short body", append(frame(le, make([]byte, 5))[:4], "abc"...), io.ErrUnexpectedEOF},
	}
	for _, c := range cases {
		if _, err := ReadFrame(bytes.NewReader(c.in), le); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	// Big-endian on the socket.
	if b, _ := ReadFrame(bytes.NewReader(frame(binary.BigEndian, []byte("x"))), binary.BigEndian); string(b) != "x" {
		t.Error("big endian")
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }

func TestWriteFrame(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFrame(&buf, binary.LittleEndian, []byte("{}")); err != nil || !bytes.Equal(buf.Bytes(), frame(binary.LittleEndian, []byte("{}"))) {
		t.Fatalf("%x %v", buf.Bytes(), err)
	}
	if err := WriteFrame(&buf, binary.LittleEndian, nil); !errors.Is(err, ErrFrame) {
		t.Error("empty")
	}
	if err := WriteFrame(&buf, binary.LittleEndian, make([]byte, browserext.MaxFrame+1)); !errors.Is(err, ErrFrame) {
		t.Error("oversized")
	}
	if err := WriteFrame(&buf, binary.LittleEndian, make([]byte, browserext.MaxFrame)); err != nil {
		t.Error("largest")
	}
	if err := WriteFrame(failWriter{}, binary.LittleEndian, []byte("{}")); err == nil {
		t.Error("write error")
	}
}

// world wires a host to a fake browser (pipes) and a fake app (net.Pipe).
type world struct {
	toHost   *io.PipeWriter
	fromHost *io.PipeReader
	app      net.Conn
	done     chan int
}

func start(t *testing.T, a []string) *world {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	hostEnd, appEnd := net.Pipe()
	w := &world{toHost: inW, fromHost: outR, app: appEnd, done: make(chan int, 1)}
	h := Host{Args: a, Browser: "/usr/bin/firefox", In: inR, Out: outW, Order: binary.LittleEndian,
		Dial: func() (io.ReadWriteCloser, error) { return hostEnd, nil }}
	go func() {
		w.done <- h.Run()
		_ = outW.Close()
	}()
	t.Cleanup(func() { _ = inW.Close(); _ = appEnd.Close() })
	return w
}

func (w *world) attach(t *testing.T) browserext.Outer {
	t.Helper()
	b, err := ReadFrame(w.app, binary.BigEndian)
	if err != nil {
		t.Fatal(err)
	}
	m, err := browserext.ParseAttach(b)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestRelay(t *testing.T) {
	w := start(t, args)
	if m := w.attach(t); m.Caller != caller || m.Browser != "/usr/bin/firefox" {
		t.Fatalf("attach %+v", m)
	}
	go func() { _, _ = w.toHost.Write(frame(binary.LittleEndian, hello())) }()
	b, err := ReadFrame(w.app, binary.BigEndian)
	if err != nil || !bytes.Equal(b, hello()) {
		t.Fatalf("relayed %q %v", b, err)
	}
	go func() { _ = WriteFrame(w.app, binary.BigEndian, helloOK()) }()
	b, err = ReadFrame(w.fromHost, binary.LittleEndian)
	if err != nil || !bytes.Equal(b, helloOK()) {
		t.Fatalf("answer %q %v", b, err)
	}
	_ = w.toHost.Close() // the browser closes the port
	if s := <-w.done; s != ExitOK {
		t.Fatalf("exit %d", s)
	}
}

func TestRelayAppCloses(t *testing.T) {
	w := start(t, args)
	w.attach(t)
	_ = w.app.Close()
	if s := <-w.done; s != ExitOK {
		t.Fatalf("exit %d", s)
	}
}

func TestRelayRefuses(t *testing.T) {
	// A message outside the extension's schema ends the host; nothing reaches the app.
	w := start(t, args)
	w.attach(t)
	go func() { _, _ = w.toHost.Write(frame(binary.LittleEndian, helloOK())) }()
	if s := <-w.done; s != ExitError {
		t.Fatalf("exit %d", s)
	}
	if _, err := ReadFrame(w.app, binary.BigEndian); err == nil {
		t.Fatal("refused message was relayed")
	}
	// A frame outside the app's schema ends the host too.
	w = start(t, args)
	w.attach(t)
	go func() { _ = WriteFrame(w.app, binary.BigEndian, hello()) }()
	if s := <-w.done; s != ExitError {
		t.Fatalf("exit %d", s)
	}
	// A broken frame from the app.
	w = start(t, args)
	w.attach(t)
	go func() { _, _ = w.app.Write([]byte{0, 0, 0, 0}) }()
	if s := <-w.done; s != ExitError {
		t.Fatalf("exit %d", s)
	}
	// The browser's side cannot take the answer.
	w = start(t, args)
	w.attach(t)
	_ = w.fromHost.Close()
	go func() { _ = WriteFrame(w.app, binary.BigEndian, helloOK()) }()
	if s := <-w.done; s != ExitError {
		t.Fatalf("exit %d", s)
	}
}

func TestBadCaller(t *testing.T) {
	h := Host{Args: []string{"x"}, Dial: func() (io.ReadWriteCloser, error) { t.Fatal("dialled"); return nil, nil }}
	if h.Run() != ExitError {
		t.Fatal("bad caller")
	}
}

type brokenConn struct{ failWriter }

func (brokenConn) Read([]byte) (int, error) { return 0, io.EOF }
func (brokenConn) Close() error             { return nil }

func TestAttachFails(t *testing.T) {
	h := Host{Args: args, Order: binary.LittleEndian, In: strings.NewReader(""), Out: io.Discard,
		Dial: func() (io.ReadWriteCloser, error) { return brokenConn{}, nil }}
	if h.Run() != ExitError {
		t.Fatal("attach write failure")
	}
}

func TestNoApp(t *testing.T) {
	noApp := func() (io.ReadWriteCloser, error) { return nil, errors.New("connection refused") }
	var out bytes.Buffer
	h := Host{Args: args, Order: binary.LittleEndian, In: bytes.NewReader(frame(binary.LittleEndian, hello())), Out: &out, Dial: noApp}
	if h.Run() != ExitOK {
		t.Fatal("no app")
	}
	b, err := ReadFrame(&out, binary.LittleEndian)
	if err != nil || string(b) != `{"t":"error","code":"no-app"}` {
		t.Fatalf("answer %q %v", b, err)
	}
	h.In, h.Out = bytes.NewReader(frame(binary.LittleEndian, helloOK())), io.Discard
	if h.Run() != ExitError {
		t.Fatal("invalid first message without app")
	}
	h.In = strings.NewReader("")
	if h.Run() != ExitOK {
		t.Fatal("closed port without app")
	}
}

func FuzzReadFrame(f *testing.F) {
	f.Add(frame(binary.LittleEndian, hello()))
	f.Add([]byte{0xff, 0xff, 0xff, 0x7f, 1})
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := ReadFrame(bytes.NewReader(b), binary.LittleEndian)
		if err == nil {
			if len(m) == 0 || len(m) > browserext.MaxFrame {
				t.Fatalf("frame of %d bytes", len(m))
			}
		}
		var out bytes.Buffer
		_ = relay(bytes.NewReader(b), binary.LittleEndian, &out, binary.BigEndian, browserext.ParseFromExtension)
		// What the host relays is only valid messages of the extension's direction.
		for out.Len() > 0 {
			r, err := ReadFrame(&out, binary.BigEndian)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := browserext.ParseFromExtension(r); err != nil {
				t.Fatalf("relayed %q", r)
			}
		}
	})
}
