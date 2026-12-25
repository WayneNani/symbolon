//go:build linux || darwin

package agentsock

import (
	"context"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/sshagent"
)

// fakeAgent answers the first request of every connection with the given bytes and closes it.
func fakeAgent(t *testing.T, answer []byte) string {
	t.Helper()
	path := filepath.Join(shortDir(t), "f.sock")
	l, err := net.Listen("unix", path)
	noErr(t, err)
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = c.Read(make([]byte, 64))
			_, _ = c.Write(answer)
			_ = c.Close()
		}
	}()
	return path
}

func TestProbe(t *testing.T) {
	// A Symbolon agent.
	path := filepath.Join(shortDir(t), "s", "a.sock")
	l, err := Listen(path)
	noErr(t, err)
	ag := sshagent.New(sshagent.Config{Now: time.Now})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		Serve(ctx, l, func(ctx context.Context, c *net.UnixConn, p sshagent.Peer) { _ = ag.Serve(ctx, c, p) })
		close(done)
	}()
	if ok, err := Probe(path); err != nil || !ok {
		t.Fatalf("symbolon agent: %v %v", ok, err)
	}
	cancel()
	<-done
	if _, err := Probe(path); err == nil {
		t.Fatal("probe of a closed agent")
	}
	// Other agents and broken answers.
	success := []byte{0, 0, 0, 1, 6}
	for name, c := range map[string]struct {
		answer []byte
		ok     bool
		err    bool
	}{
		"other agent":   {[]byte{0, 0, 0, 1, 5}, false, false},
		"no extension":  {success, false, false},
		"oversized":     {[]byte{0, 0, 0x10, 1, 6}, false, false},
		"limit":         {append([]byte{0, 0, 0x10, 0}, make([]byte, 4096)...), false, false},
		"no answer":     {nil, false, true},
		"short header":  {[]byte{0, 0}, false, true},
		"short message": {[]byte{0, 0, 0, 9, 6}, false, true},
	} {
		ok, err := Probe(fakeAgent(t, c.answer))
		if ok != c.ok || (err != nil) != c.err {
			t.Errorf("%s: %v %v", name, ok, err)
		}
	}
}

func TestServe(t *testing.T) {
	path := filepath.Join(shortDir(t), "s", "a.sock")
	l, err := Listen(path)
	noErr(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan sshagent.Peer, 2)
	done := make(chan struct{})
	go func() {
		Serve(ctx, l, func(ctx context.Context, c *net.UnixConn, p sshagent.Peer) {
			served <- p
			<-ctx.Done() // a connection that stays open until the end
		})
		close(done)
	}()
	c1, err := net.Dial("unix", path)
	noErr(t, err)
	defer func() { _ = c1.Close() }()
	<-served
	c2, err := net.Dial("unix", path)
	noErr(t, err)
	defer func() { _ = c2.Close() }()
	<-served
	cancel()
	<-done
	// Both connections were closed by Serve.
	for _, c := range []net.Conn{c1, c2} {
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Read(make([]byte, 1)); err == nil {
			t.Fatal("connection left open")
		}
	}
}
