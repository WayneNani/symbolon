package e2e_test

import (
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/logs"
)

// TestClockSkew (spec/05 SV-11): a client whose clock runs 10 minutes ahead signs in (sign-in carries no client
// time), but the server refuses its requests for the proof's time with the detail ProofTimeRejected over the real
// handler chain; the client reports ErrClock with the server's difference instead of "sign in required".
func TestClockSkew(t *testing.T) {
	w := newWorld(t)
	pool := x509.NewCertPool()
	pool.AddCert(w.srv.Certificate())
	skewed, err := client.New(client.Config{Server: w.url, RootCAs: pool,
		Now: func() time.Time { return time.Now().Add(10 * time.Minute) }})
	ok(t, err)
	d, out, err := account.Create(opts("laptop"))
	ok(t, err)
	s, err := skewed.CreateAccount(w.ctx, w.invite(), "alice", out.Account[0], keys(t, d))
	ok(t, err)
	_, err = s.GetLog(w.ctx, logs.LogID{Kind: logs.KindAccount, ID: d.Log().Account()}, 0)
	var ce *client.ClockError
	if !errors.Is(err, client.ErrClock) || !errors.As(err, &ce) || ce.Offset > -9*time.Minute || ce.Offset < -11*time.Minute {
		t.Fatalf("skewed client: %v", err)
	}
}
