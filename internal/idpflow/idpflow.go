// Package idpflow is the login of a native client at an org's OpenID Connect IdP (spec/24 IP-5…IP-8, RFC 8252):
// discovery, the authorization code flow with PKCE (S256) and a loopback redirect on 127.0.0.1, the token request
// of a public client, and the client's own verification of the ID token with the IdP's key set. The ID token's
// nonce binds the server session in which it will be presented (IP-6). Access and refresh tokens are discarded.
//
// The parsers and checks are in core/oidc; this package does the I/O. The IdP gates access only and never sees or
// releases keys (IP-1).
package idpflow

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/oidc"
)

// Errors of the flow.
var (
	// ErrHTTP: an IdP endpoint answered with another status than 200, or could not be reached.
	ErrHTTP = errors.New("idpflow: IdP request failed")
	// ErrDenied: the IdP redirected back with an error (the user cancelled, or the IdP refused).
	ErrDenied = errors.New("idpflow: the IdP refused the login")
	// ErrState: the callback carried another state (a forged or stale redirect) or no code.
	ErrState = errors.New("idpflow: invalid callback")
	// ErrTimeout: no callback arrived in time.
	ErrTimeout = errors.New("idpflow: no login within the time limit")
)

// Defaults of the flow.
const (
	// DefaultTimeout is how long the loopback listener waits for the callback (IP-6).
	DefaultTimeout = 5 * time.Minute
	// requestTimeout bounds each request to the IdP.
	requestTimeout = 10 * time.Second
	callbackPath   = "/callback"
)

// Config holds the dependencies of a login; the zero value uses the defaults.
type Config struct {
	// HTTP reaches the IdP; nil means a client with a 10 s timeout that follows no redirects.
	HTTP *http.Client
	// Open opens the authorization URL in the system browser; nil (or an error) leaves it to the user, who sees
	// the URL through Show.
	Open func(ctx context.Context, url string) error
	// Show tells the user the authorization URL (always called, before Open).
	Show func(url string)
	// Listen opens the loopback listener; nil means 127.0.0.1 on an ephemeral port.
	Listen func() (net.Listener, error)
	// Timeout bounds the wait for the callback; zero means DefaultTimeout.
	Timeout time.Duration
	// Now is the clock of the token check; nil means time.Now.
	Now func() time.Time
}

// Request names the IdP policy (spec/24 IP-4) and the session the token will be presented in.
type Request struct {
	Issuer, ClientID, Group string
	// Scope is the requested scope: "openid", plus "groups" with a group, plus Extra.
	Extra []string
	// SessionKey is the public key of the server session (05 SV-1); the nonce binds it (IP-6).
	SessionKey []byte
}

// Result is a verified login: the ID token to present and its claims.
type Result struct {
	IDToken string
	Claims  *oidc.Claims
}

// Login runs the flow of IP-5…IP-8 and returns the verified ID token.
func (c Config) Login(ctx context.Context, r Request) (*Result, error) {
	c = c.withDefaults()
	p, keys, err := c.provider(ctx, r)
	if err != nil {
		return nil, err
	}
	ln, err := c.Listen()
	if err != nil {
		return nil, err
	}
	f := c.flow(r, p, keys, fmt.Sprintf("http://%s%s", ln.Addr().String(), callbackPath))
	code, err := c.callback(ctx, ln, f.state, f.URL)
	if err != nil {
		return nil, err
	}
	return f.Finish(ctx, code)
}

// Flow is a login that waits for the redirect of a mobile app (spec/24 IP-8b): the IdP's endpoints and key set, the
// redirect URI, the state, the PKCE verifier and the nonce. URL is the authorization URL to open.
type Flow struct {
	URL string

	c                         Config
	r                         Request
	p                         *oidc.Provider
	keys                      *oidc.KeySet
	redirect, state, verifier string
	nonce                     string
}

// Begin prepares a login with a claimed https redirect (IP-8b): it checks the redirect URI (oidc.CheckRedirect),
// fetches discovery and key set (IP-5) and returns the flow with its authorization URL (IP-6). Nothing listens: the
// platform hands the redirect to the app, which passes it to Redirected.
func (c Config) Begin(ctx context.Context, r Request, redirect string) (*Flow, error) {
	if err := oidc.CheckRedirect(redirect); err != nil {
		return nil, err
	}
	c = c.withDefaults()
	p, keys, err := c.provider(ctx, r)
	if err != nil {
		return nil, err
	}
	return c.flow(r, p, keys, redirect), nil
}

// provider fetches the discovery document and the key set of the issuer (IP-5).
func (c Config) provider(ctx context.Context, r Request) (*oidc.Provider, *oidc.KeySet, error) {
	var p *oidc.Provider
	raw, err := c.get(ctx, oidc.DiscoveryURL(r.Issuer))
	if err == nil {
		p, err = oidc.ParseDiscovery(raw, r.Issuer)
	}
	if err != nil {
		return nil, nil, err
	}
	var keys *oidc.KeySet
	raw, err = c.get(ctx, p.JWKSURI)
	if err == nil {
		keys, err = oidc.ParseKeySet(raw)
	}
	if err != nil {
		return nil, nil, err
	}
	return p, keys, nil
}

// flow creates the state, the PKCE verifier and the nonce of a login and its authorization URL (IP-6).
func (c Config) flow(r Request, p *oidc.Provider, keys *oidc.KeySet, redirect string) *Flow {
	f := &Flow{c: c, r: r, p: p, keys: keys, redirect: redirect, state: oidc.Encode(random(32)),
		verifier: oidc.Encode(random(32)), nonce: oidc.Nonce(r.SessionKey)}
	f.URL = oidc.AuthorizationURL(p.AuthorizationEndpoint, oidc.AuthRequest{ClientID: r.ClientID,
		RedirectURI: redirect, Scope: scope(r), State: f.state, Nonce: f.nonce, Challenge: oidc.Challenge(f.verifier)})
	return f
}

// Code checks a redirect the platform handed to the app (oidc.ParseCallback) and returns its authorization code:
// ErrDenied when the IdP ended the login, ErrState for anything that is not a callback of this login.
func (f *Flow) Code(callback string) (string, error) {
	code, err := oidc.ParseCallback(f.redirect, callback, f.state)
	if errors.Is(err, oidc.ErrDenied) {
		return "", ErrDenied
	}
	if err != nil {
		return "", ErrState
	}
	return code, nil
}

// Finish exchanges the code (IP-7) and verifies the ID token with the IdP's key set on the configured clock (IP-8).
func (f *Flow) Finish(ctx context.Context, code string) (*Result, error) {
	raw, err := f.c.post(ctx, f.p.TokenEndpoint, oidc.TokenForm(f.r.ClientID, code, f.redirect, f.verifier))
	if err != nil {
		return nil, err
	}
	token, err := oidc.ParseTokenResponse(raw)
	if err != nil {
		return nil, err
	}
	claims, err := oidc.Verify(token, f.keys, oidc.Expect{Issuer: f.r.Issuer, ClientID: f.r.ClientID,
		Group: f.r.Group, Nonce: f.nonce, Now: uint64(f.c.Now().Unix())}) //nolint:gosec // G115: after 1970
	if err != nil {
		return nil, err
	}
	return &Result{IDToken: token, Claims: claims}, nil
}

func (c Config) withDefaults() Config {
	if c.HTTP == nil {
		c.HTTP = &http.Client{Timeout: requestTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	if c.Show == nil {
		c.Show = func(string) {}
	}
	if c.Listen == nil {
		c.Listen = func() (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") }
	}
	if c.Timeout == 0 {
		c.Timeout = DefaultTimeout
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	return c
}

// scope returns the scope of IP-6.
func scope(r Request) string {
	s := []string{"openid"}
	if r.Group != "" {
		s = append(s, "groups")
	}
	return strings.Join(append(s, r.Extra...), " ")
}

// random returns n bytes of the operating system's CSPRNG (crypto/rand never fails since Go 1.24).
func random(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// get fetches an IdP document over the configured client (IP-5: status 200, at most oidc.MaxDocument + 1 bytes
// read; the parser refuses larger documents).
func (c Config) get(ctx context.Context, u string) ([]byte, error) {
	return c.do(ctx, http.MethodGet, u, nil)
}

// post sends the token request (IP-7).
func (c Config) post(ctx context.Context, u string, form url.Values) ([]byte, error) {
	return c.do(ctx, http.MethodPost, u, form)
}

func (c Config) do(ctx context.Context, method, u string, form url.Values) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, u, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrHTTP, err)
	}
	req.Header.Set("Accept", "application/json")
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	res, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrHTTP, err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: %s answered %d", ErrHTTP, req.URL.Host, res.StatusCode)
	}
	return io.ReadAll(io.LimitReader(res.Body, oidc.MaxDocument+1))
}

// page is the static answer of the loopback listener (no external resources).
const page = "<!doctype html><meta charset=utf-8><title>Symbolon</title><p>Login received. You can close this window " +
	"and return to Symbolon.</p>"

type answer struct {
	code string
	err  error
}

// callback serves the loopback listener until the first callback to /callback arrives, the timeout passes or ctx
// ends; other paths are answered 404 and do not end the flow (IP-6).
func (c Config) callback(ctx context.Context, ln net.Listener, state, auth string) (string, error) {
	done := make(chan answer, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+callbackPath, func(w http.ResponseWriter, r *http.Request) {
		a := parseCallback(r.URL.Query(), state)
		select {
		case done <- a:
		default: // a second callback: the first one decides
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'")
		_, _ = io.WriteString(w, page)
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()
	c.Show(auth)
	if c.Open != nil {
		_ = c.Open(ctx, auth) // the user can always open the URL shown
	}
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	select {
	case a := <-done:
		return a.code, a.err
	case <-ctx.Done():
		return "", ErrTimeout
	}
}

// parseCallback checks the callback parameters: no error, the state of this flow (constant time) and a code.
func parseCallback(q url.Values, state string) answer {
	if q.Has("error") {
		return answer{err: ErrDenied}
	}
	if !crypto.EqualCode(q.Get("state"), state) {
		return answer{err: ErrState}
	}
	code := q.Get("code")
	if code == "" {
		return answer{err: ErrState}
	}
	return answer{code: code}
}
