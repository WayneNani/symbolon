package agentsock

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	stdsync "sync"
	"time"

	"github.com/WayneNani/symbolon/core/sshagent"
)

// Accepter is the part of a Listener that Serve uses.
type Accepter interface {
	Accept() (*net.UnixConn, sshagent.Peer, error)
	Close() error
}

// Serve accepts connections until ctx ends or Accept fails and serves each one with serve in its own goroutine.
// When it stops it closes the listener and every open connection and waits for the goroutines.
func Serve(ctx context.Context, l Accepter, serve func(ctx context.Context, c *net.UnixConn, p sshagent.Peer)) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg stdsync.WaitGroup
	conns := map[*net.UnixConn]bool{}
	var mu stdsync.Mutex
	wg.Go(func() {
		<-ctx.Done()
		_ = l.Close()
		mu.Lock()
		defer mu.Unlock()
		for c := range conns {
			_ = c.Close()
		}
	})
	for {
		c, peer, err := l.Accept()
		if err != nil {
			break
		}
		mu.Lock()
		conns[c] = true
		mu.Unlock()
		wg.Go(func() {
			serve(ctx, c, peer)
			mu.Lock()
			delete(conns, c)
			mu.Unlock()
			_ = c.Close()
		})
	}
	cancel()
	wg.Wait()
}

// probeTimeout bounds a Probe; maxProbeAnswer bounds the answer it reads.
const (
	probeTimeout   = 2 * time.Second
	maxProbeAnswer = 4096
)

// Probe reports whether a Symbolon agent answers at path (plan 2.12: the CLI starts no second agent next to the
// desktop app's, and the app reports a socket taken by the CLI's agent): it sends the query extension and looks for
// sshagent.ExtSymbolon in the answer. Another agent, or an answer that is not a query answer, is false; a path
// nobody listens on is an error.
func Probe(path string) (bool, error) {
	c, err := net.DialTimeout("unix", path, probeTimeout)
	if err != nil {
		return false, err
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(probeTimeout)) // failures of the deadline and the write show in the read
	_, _ = c.Write(sshagent.QueryRequest())
	var h [4]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return false, err
	}
	n := binary.BigEndian.Uint32(h[:])
	if n > maxProbeAnswer {
		return false, nil
	}
	msg := make([]byte, n)
	if _, err := io.ReadFull(c, msg); err != nil {
		return false, err
	}
	return sshagent.IsSymbolon(msg), nil
}
