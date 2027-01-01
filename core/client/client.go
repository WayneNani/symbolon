package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/api/gen/symbolon/v1/symbolonv1connect"
	"github.com/WayneNani/symbolon/core/sync"
)

// Defaults of Config.
const (
	DefaultTimeout     = 30 * time.Second
	DefaultMaxResponse = 16 << 20  // the server's send limit
	DefaultMaxTotal    = 256 << 20 // all pages of one list operation
)

// maxRequest is the server's request body limit (an item blob of 1 MiB + 64 KiB plus framing).
const maxRequest = 2 << 20

// Config configures a Client.
type Config struct {
	// Server is the server's public origin, for example "https://vault.example.org" (no path, query or user
	// info). It is signed into every sign-in message (spec/05 §17), so it must equal the server's configured
	// origin.
	Server string
	// RootCAs verifies the server certificate; nil means the system roots.
	RootCAs *x509.CertPool
	// Timeout bounds each request including reading the response; 0 means DefaultTimeout.
	Timeout time.Duration
	// MaxResponse bounds the body of one response in bytes; 0 means DefaultMaxResponse.
	MaxResponse int64
	// MaxTotal bounds the bytes of all pages one list operation collects; 0 means DefaultMaxTotal.
	MaxTotal int
	// AllowInsecureHTTP permits an http:// server URL. For tests against a local server only: without TLS the
	// session token and every payload travel in clear.
	AllowInsecureHTTP bool
	// Now is the clock for request proofs; nil means time.Now.
	Now func() time.Time
	// RoundTripper replaces the HTTP transport (tests); nil means a transport with the TLS settings above.
	RoundTripper http.RoundTripper
}

// Client is a connection to one Symbolon server. It creates sessions (CreateAccount, SignIn) and anonymous
// transports for the public operations (Anonymous). It never logs; payloads appear in no error.
type Client struct {
	origin   string
	timeout  time.Duration
	maxResp  int64
	maxTotal int
	now      func() time.Time
	base     http.RoundTripper
	anon     *Session
}

// New checks the configuration and returns a client. No request is sent.
func New(cfg Config) (*Client, error) {
	origin, err := parseOrigin(cfg.Server, cfg.AllowInsecureHTTP)
	if err != nil {
		return nil, err
	}
	c := &Client{origin: origin, timeout: orDefault(cfg.Timeout, DefaultTimeout),
		maxResp: orDefault(cfg.MaxResponse, DefaultMaxResponse), maxTotal: orDefault(cfg.MaxTotal, DefaultMaxTotal),
		now: cfg.Now, base: cfg.RoundTripper}
	if c.now == nil {
		c.now = time.Now
	}
	if c.base == nil {
		c.base = &http.Transport{
			Proxy:               http.ProxyFromEnvironment,
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: cfg.RootCAs},
			ForceAttemptHTTP2:   true,
			TLSHandshakeTimeout: 10 * time.Second,
			IdleConnTimeout:     90 * time.Second,
		}
	}
	c.anon = c.newSession()
	return c, nil
}

// Origin returns the server origin the client signs into sign-in messages.
func (c *Client) Origin() string { return c.origin }

// Anonymous returns a transport without a session: CreatePairing, TakePairingResponse and FetchRecovery work,
// every other operation fails with ErrUnauthenticated.
func (c *Client) Anonymous() *Session { return c.anon }

func orDefault[T int | int64 | time.Duration](v, def T) T {
	if v <= 0 {
		return def
	}
	return v
}

// parseOrigin accepts "https://host[:port]" with an optional trailing slash, and http:// only when allowed.
func parseOrigin(raw string, allowHTTP bool) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", ErrConfig
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !allowHTTP {
			return "", ErrInsecure
		}
	default:
		return "", ErrInsecure
	}
	if u.Host == "" {
		return "", ErrConfig
	}
	if u.User != nil {
		return "", ErrConfig
	}
	if strings.TrimSuffix(u.Path, "/") != "" {
		return "", ErrConfig
	}
	if u.RawQuery != "" {
		return "", ErrConfig
	}
	if u.Fragment != "" {
		return "", ErrConfig
	}
	return u.Scheme + "://" + u.Host, nil
}

// services are the Connect clients of one session.
type services struct {
	auth    symbolonv1connect.AuthServiceClient
	account symbolonv1connect.AccountServiceClient
	vault   symbolonv1connect.VaultServiceClient
	pairing symbolonv1connect.PairingServiceClient
	machine symbolonv1connect.MachineServiceClient
	share   symbolonv1connect.SharingServiceClient
	links   symbolonv1connect.ShareLinkServiceClient
	reqs    symbolonv1connect.RequestLinkServiceClient
	privacy symbolonv1connect.PrivacyServiceClient
	attach  symbolonv1connect.AttachmentServiceClient
	emerg   symbolonv1connect.EmergencyServiceClient
	relay   symbolonv1connect.OrgRelayServiceClient
	push    symbolonv1connect.PushServiceClient
	access  symbolonv1connect.AccessServiceClient
	agents  symbolonv1connect.AgentServiceClient
	tlog    symbolonv1connect.TransparencyServiceClient
	idp     symbolonv1connect.IdPServiceClient
	sync    symbolonv1connect.SyncServiceClient
}

// newSession returns a session without credentials whose Connect clients sign requests once it has some.
func (c *Client) newSession() *Session {
	s := &Session{c: c}
	hc := &http.Client{
		Transport: &signer{s: s, base: c.base, max: c.maxResp},
		Timeout:   c.timeout,
		// A redirect could lead to plain HTTP or another host; Connect never needs one.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	opts := []connect.ClientOption{
		connect.WithSendMaxBytes(maxRequest),
		// No response compression: the size limit of the transport then bounds the message itself.
		connect.WithAcceptCompression("gzip", nil, nil),
	}
	s.svc = services{
		auth:    symbolonv1connect.NewAuthServiceClient(hc, c.origin, opts...),
		account: symbolonv1connect.NewAccountServiceClient(hc, c.origin, opts...),
		vault:   symbolonv1connect.NewVaultServiceClient(hc, c.origin, opts...),
		pairing: symbolonv1connect.NewPairingServiceClient(hc, c.origin, opts...),
		machine: symbolonv1connect.NewMachineServiceClient(hc, c.origin, opts...),
		share:   symbolonv1connect.NewSharingServiceClient(hc, c.origin, opts...),
		links:   symbolonv1connect.NewShareLinkServiceClient(hc, c.origin, opts...),
		reqs:    symbolonv1connect.NewRequestLinkServiceClient(hc, c.origin, opts...),
		privacy: symbolonv1connect.NewPrivacyServiceClient(hc, c.origin, opts...),
		attach:  symbolonv1connect.NewAttachmentServiceClient(hc, c.origin, opts...),
		emerg:   symbolonv1connect.NewEmergencyServiceClient(hc, c.origin, opts...),
		relay:   symbolonv1connect.NewOrgRelayServiceClient(hc, c.origin, opts...),
		push:    symbolonv1connect.NewPushServiceClient(hc, c.origin, opts...),
		access:  symbolonv1connect.NewAccessServiceClient(hc, c.origin, opts...),
		agents:  symbolonv1connect.NewAgentServiceClient(hc, c.origin, opts...),
		tlog:    symbolonv1connect.NewTransparencyServiceClient(hc, c.origin, opts...),
		idp:     symbolonv1connect.NewIdPServiceClient(hc, c.origin, opts...),
		sync:    symbolonv1connect.NewSyncServiceClient(hc, c.origin, opts...),
	}
	return s
}

// ResolveAccount returns the account id of a handle (spec/05 §2, §3 step 1, §4).
func (c *Client) ResolveAccount(ctx context.Context, handle string) (sync.ID, error) {
	res, err := unary(ctx, c.anon, c.anon.svc.auth.ResolveAccount, &symbolonv1.ResolveAccountRequest{Handle: handle})
	if err != nil {
		return sync.ID{}, err
	}
	return toID(res.GetAccountId())
}

// RelyingParty returns the RP ID the server reports before an account exists (GetRelyingParty, spec/02 RI-8). It is
// only compared with the RP ID the user gave (rpid.MatchServer), never adopted.
func (s *Session) RelyingParty(ctx context.Context) (string, error) {
	res, err := unary(ctx, s, s.svc.auth.GetRelyingParty, &symbolonv1.GetRelyingPartyRequest{})
	if err != nil {
		return "", err
	}
	return res.GetRpId(), nil
}

// limited fails a response body that exceeds max bytes with ErrLimit.
type limited struct {
	r   io.ReadCloser
	max int64
	n   int64
}

func (l *limited) Read(p []byte) (int, error) {
	n, err := l.r.Read(p)
	l.n += int64(n)
	if l.n > l.max {
		return 0, ErrLimit
	}
	return n, err
}

func (l *limited) Close() error { return l.r.Close() }
