package agentclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/agent"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

// Broker tokens (spec/23 AG-19): an approval for a secret with a broker carries a grant instead of a value. The Asker
// posts it to the broker, checks the broker's bundle against the kid the decision names, opens the token and
// returns the decision with the token as its value and the window cut to the token's end.

// ErrNoBroker reports an approval with a grant while no broker is configured.
var ErrNoBroker = errors.New("agentclient: the approval is for a broker token, but no broker is configured (--broker)")

// ErrRedeem reports a failed redemption at the broker (unreachable, a status other than 200, a malformed answer).
var ErrRedeem = errors.New("agentclient: the broker did not issue the token")

// ErrBrokerRestarted reports a grant that the broker refuses because it started after, or less than two minutes before,
// the approval (22 BR-41). It comes with ErrRedeem.
var ErrBrokerRestarted = errors.New("the broker was restarted around the time of the approval and no longer accepts " +
	"it; ask again, at the earliest two minutes after the restart")

// Redeemer posts a redemption to a broker and returns its answer (*BrokerClient).
type Redeemer interface {
	Redeem(ctx context.Context, r *agent.Redemption) (*agent.Redeemed, error)
}

// BrokerTimeout bounds one redemption: the broker mints the token at a third-party service.
const BrokerTimeout = 60 * time.Second

// BrokerClient redeems grants at one symbolon-broker over HTTPS (TLS 1.3; http only for a loopback host, tests),
// without proxies from the environment, redirects or cookies.
type BrokerClient struct {
	base   string
	client *http.Client
}

// NewBrokerClient returns a client for the broker at base (its URL without the path); roots nil means the system
// roots.
func NewBrokerClient(base string, roots *x509.CertPool) (*BrokerClient, error) {
	u, err := url.Parse(base)
	if err != nil {
		return nil, fmt.Errorf("%w: broker URL", ErrRedeem)
	}
	if !secure(u) {
		return nil, fmt.Errorf("%w: the broker URL must be https", ErrRedeem)
	}
	if !bare(u) {
		return nil, fmt.Errorf("%w: the broker URL has a query, fragment or user", ErrRedeem)
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}}
	return &BrokerClient{base: strings.TrimSuffix(base, "/"), client: &http.Client{Timeout: BrokerTimeout,
		Transport: tr, CheckRedirect: noRedirect}}, nil
}

// noRedirect makes the client return a redirect as the response (refused as a status other than 200).
func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// secure accepts https, and http on a loopback host (tests).
func secure(u *url.URL) bool {
	if u.Scheme == "https" {
		return true
	}
	if u.Scheme != "http" {
		return false
	}
	return net.ParseIP(u.Hostname()).IsLoopback()
}

// bare reports whether u has neither query nor fragment nor user info.
func bare(u *url.URL) bool {
	if u.RawQuery != "" {
		return false
	}
	if u.Fragment != "" {
		return false
	}
	return u.User == nil
}

// Redeem implements Redeemer.
func (c *BrokerClient) Redeem(ctx context.Context, r *agent.Redemption) (*agent.Redeemed, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+agent.RedeemPath, bytes.NewReader(r.Encode()))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrRedeem, err)
	}
	req.Header.Set("Content-Type", agent.RedeemType)
	res, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrRedeem, err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		if refusal(res) == agent.RedeemRestarted {
			return nil, fmt.Errorf("%w: %w", ErrRedeem, ErrBrokerRestarted)
		}
		return nil, fmt.Errorf("%w: status %d", ErrRedeem, res.StatusCode)
	}
	b, _ := io.ReadAll(io.LimitReader(res.Body, agent.MaxRedeem+1)) // a read error leaves a body that does not decode
	a, err := agent.DecodeRedeemed(b)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrRedeem, err)
	}
	return a, nil
}

// refusal returns the error code of an answer other than 200 (22 BR-31), "" if it has none.
func refusal(res *http.Response) string {
	var e struct {
		Error string `json:"error"`
	}
	_ = json.NewDecoder(io.LimitReader(res.Body, 1024)).Decode(&e) // anything else leaves it empty
	return e.Error
}

// redeem exchanges the grant of an approval, checked against the owner log that opened it, for the token (AG-19) and returns a copy of the decision with the token
// as its value, no grant, and the window cut to the seconds the token has left at the agent's clock.
func (a *Asker) redeem(ctx context.Context, owner *logs.AccountLog, r *agent.Request, d *agent.Decision) (
	*agent.Decision, error) {
	if a.broker == nil {
		return nil, ErrNoBroker
	}
	id, kid, err := agent.BrokerOf(owner, r, d)
	if err != nil {
		return nil, err
	}
	ans, err := a.broker.Redeem(ctx, &agent.Redemption{V: agent.Version, Agent: r.Agent, Request: r.Request,
		Grant: d.Grant})
	if err != nil {
		return nil, err
	}
	b, err := crypto.ParseBundle(ans.Bundle)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrRedeem, err)
	}
	if b.Kid() != kid {
		return nil, agent.ErrBroker
	}
	tok, err := agent.OpenToken(a.machine.Identity().Keys(), b, id, r, d, ans.Token)
	if err != nil {
		return nil, err
	}
	now := unix(a.now())
	if tok.Expires <= now {
		return nil, agent.ErrGrant
	}
	out := *d
	out.Value, out.Grant, out.Window = tok.Value, nil, min(d.Window, tok.Expires-now)
	return &out, nil
}
