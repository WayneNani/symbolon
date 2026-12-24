package machinehost

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
)

// DefaultHealth is the default address of the health probes.
const DefaultHealth = "127.0.0.1:8081"

const shutdownTimeout = 10 * time.Second

// DialFunc signs the machine in at server (05 §17 SV-9); roots is the server CA pool (nil: the system roots). A failure
// to reach the server must match machine.ErrUnreachable.
type DialFunc func(ctx context.Context, server string, roots *x509.CertPool, account logs.ID,
	id *machine.Identity) (sync.Transport, error)

// Config describes the two listeners of a service.
type Config struct {
	API            string      // address of Handler
	TLS            *tls.Config // of API; nil: plain HTTP
	Handler        http.Handler
	WriteTimeout   time.Duration
	MaxHeaderBytes int
	Health         string // loopback address of Probes
	Probes         http.Handler
	Logger         *slog.Logger
	// Listen opens the listeners (tests); nil means net.Listen.
	Listen func(network, addr string) (net.Listener, error)
}

// Host is a running service.
type Host struct {
	API, Health string // the bound addresses
	servers     [2]*http.Server
	done        chan error
}

// Start opens both listeners and serves them until Shutdown.
func Start(c Config) (*Host, error) {
	listen := c.Listen
	if listen == nil {
		listen = net.Listen
	}
	api, err := listen("tcp", c.API)
	if err != nil {
		return nil, err
	}
	health, err := listen("tcp", c.Health)
	if err != nil {
		_ = api.Close()
		return nil, err
	}
	if c.TLS != nil {
		api = tls.NewListener(api, c.TLS)
	}
	quiet := log.New(quietWriter{c.Logger}, "", 0)
	h := &Host{API: api.Addr().String(), Health: health.Addr().String(), done: make(chan error, 2),
		servers: [2]*http.Server{
			{Handler: c.Handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
				WriteTimeout: c.WriteTimeout, IdleTimeout: 60 * time.Second, MaxHeaderBytes: c.MaxHeaderBytes,
				ErrorLog: quiet},
			{Handler: c.Probes, ReadHeaderTimeout: 5 * time.Second, ErrorLog: quiet}}}
	for i, l := range []net.Listener{api, health} {
		go func() { h.done <- h.servers[i].Serve(l) }()
	}
	return h, nil
}

// Wait returns nil once ctx ends, or the error of a listener that failed before.
func (h *Host) Wait(ctx context.Context) error {
	select {
	case err := <-h.done:
		return err
	case <-ctx.Done():
		return nil
	}
}

// Shutdown ends both servers gracefully within 10 seconds.
func (h *Host) Shutdown() error {
	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	return errors.Join(h.servers[0].Shutdown(ctx), h.servers[1].Shutdown(ctx))
}

// quietWriter replaces the HTTP server's error lines, which can name client addresses, by a fixed message.
type quietWriter struct{ logger *slog.Logger }

func (q quietWriter) Write(p []byte) (int, error) {
	q.logger.Warn("http server error (details withheld)")
	return len(p), nil
}

// Healthcheck asks the health listener at addr for a probe, "live" (/healthz) or "ready" (/readyz), and returns the
// exit code: 0 for 200, 1 for anything else, 2 for an unknown probe (the caller prints its usage).
func Healthcheck(ctx context.Context, addr, probe string, stderr io.Writer) int {
	path, ok := map[string]string{"live": "/healthz", "ready": "/readyz"}[probe]
	if !ok {
		return 2
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+path, nil)
	var res *http.Response
	if err == nil {
		res, err = (&http.Client{Transport: &http.Transport{Proxy: nil}}).Do(req)
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "healthcheck:", err)
		return 1
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		_, _ = fmt.Fprintln(stderr, "healthcheck: status", res.StatusCode)
		return 1
	}
	return 0
}
