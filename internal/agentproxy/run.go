package agentproxy

import (
	"context"
	"crypto/tls"
	"errors"
	"log"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/WayneNani/symbolon/internal/agentsock"
	"github.com/WayneNani/symbolon/internal/machinehost"
)

// tlsConfig is the client TLS configuration of the upstream connections (PX-6).
func tlsConfig() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS12} }

// ErrListen reports a listen address that is not loopback (PX-2).
var ErrListen = errors.New("agentproxy: the proxy listens on a loopback address only")

// Listen opens the proxy's listener on a loopback address (PX-2).
func Listen(addr string) (net.Listener, error) {
	if !machinehost.Loopback(addr) {
		return nil, ErrListen
	}
	return net.Listen("tcp", addr)
}

// socketListener is an agentsock.Listener as the net.Listener of an http.Server (PX-20).
type socketListener struct{ *agentsock.Listener }

func (l socketListener) Accept() (net.Conn, error) {
	c, _, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (l socketListener) Addr() net.Addr { return &net.UnixAddr{Net: "unix"} }

// Serve serves the proxy on l until ctx ends (PX-10: header limit, timeouts; the 15-minute write timeout covers the
// wait for a decision).
func Serve(ctx context.Context, l net.Listener, p http.Handler, logger *slog.Logger) error {
	srv := &http.Server{Handler: p, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 5 * time.Minute,
		WriteTimeout: 15 * time.Minute, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: MaxHeaderBytes,
		ErrorLog: log.New(quiet{logger}, "", 0)}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(l) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return srv.Shutdown(sctx)
}

// quiet turns net/http's error log into one fixed debug line (no request content).
type quiet struct{ l *slog.Logger }

func (q quiet) Write(p []byte) (int, error) {
	q.l.Debug("http server error")
	return len(p), nil
}
