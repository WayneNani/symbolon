// Package agentproxy is symbolon-proxy (spec/23 §6): a local HTTP forward proxy for an AI agent's sandbox. The agent
// addresses allow-listed APIs with http:// URLs and puts placeholders (symbolon://agent/<handle>) where credentials
// belong; the proxy asks the owner's devices for a decision per (handle, host) and window, puts the value into the
// allowed headers only on the way to the allow-listed host, forwards over HTTPS and removes exact echoes of the value
// from the response. With --ssh it also obtains SSH certificates of a symbolon-broker for a key that never leaves its
// SSH agent (PX-14…PX-18). With --http-socket tools that know only https:// reach it over a unix socket (PX-20).
// Everything not configured is denied; nothing secret is logged.
package agentproxy

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"regexp"
	"slices"
	"strings"
	stdsync "sync"
	"time"

	"github.com/WayneNani/symbolon/core/agent"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sshagent"
	"github.com/WayneNani/symbolon/internal/agentclient"
)

// Limits (PX-10) and defaults.
const (
	MaxPlaceholders = 16
	MaxHeaderBytes  = 64 << 10
	MaxConns        = 64
	DefaultWindow   = 5 * time.Minute
	DefaultTimeout  = agentclient.MaxTimeout // the owner may first have to reach for the phone
	// DefaultConfirm is how often the proxy checks that an open approval still stands, MaxUnconfirmed how long it
	// keeps one without an answer of the server (PX-21).
	DefaultConfirm = 5 * time.Minute
	MaxUnconfirmed = time.Hour
	// confirmTimeout bounds one such check.
	confirmTimeout = time.Minute
	// PurposeHeader carries the agent's purpose of a request; it is removed before forwarding (PX-5).
	PurposeHeader = "X-Symbolon-Purpose"
	// PlaceholderPrefix starts every placeholder (PX-4).
	PlaceholderPrefix = "symbolon://agent/"
	// ConfirmHeader names, in an answer that rests on an approval, the confirmation code of the request that asked for
	// it, one "handle=code" per handle (AG-27, PX-19). The proxy sets it itself; an upstream header of that name is
	// dropped.
	ConfirmHeader = "X-Symbolon-Confirm"
)

// Placeholder returns the placeholder of a handle.
func Placeholder(handle string) string { return PlaceholderPrefix + handle }

// placeholderRE finds placeholders; the handle grammar is checked separately (items.ValidAgentHandle).
var placeholderRE = regexp.MustCompile(`symbolon://agent/([A-Za-z0-9_-]*)`)

// Secret is one --secret of the proxy: a handle, the hosts the proxy asks for (sorted; one approval covers all) and the
// request headers in which its placeholder may appear (canonical names; default Authorization).
type Secret struct {
	Handle  string
	Hosts   []string
	Headers []string
}

// Asker asks the owner's devices (agentclient.Asker.AskWith over a machine session); it calls created once the
// server stored the request, before the wait, and returns the request and the approval.
type Asker func(ctx context.Context, p agent.Params, timeout time.Duration, created func(*agent.Request)) (
	*agent.Request, *agent.Decision, error)

// Confirmer checks that an approval of the device still stands (agentclient.Asker.Confirm over a machine session).
type Confirmer func(ctx context.Context, approver logs.ID) error

// Config configures a Proxy.
type Config struct {
	Secrets []Secret
	// SSH are the secrets of SSH broker roles (PX-14); SSHSocket is the socket of the proxy's SSH agent, named in
	// the answers of the SSH endpoint.
	SSH       []SSHSecret
	SSHSocket string
	Token     string        // the proxy token (PX-2)
	Window    time.Duration // requested window per approval (0: DefaultWindow)
	Timeout   time.Duration // wait for a decision (0: DefaultTimeout)
	Purpose   string        // purpose when a request has no PurposeHeader
	Ask       Asker
	Confirm   Confirmer
	// ConfirmEvery is the interval of Confirm while a window is open (0: DefaultConfirm).
	ConfirmEvery time.Duration
	// Upstream sends the forwarded requests (nil: HTTPS with the system roots, PX-6).
	Upstream http.RoundTripper
	Logger   *slog.Logger
	Now      func() time.Time // nil: time.Now (monotonic)
}

// Proxy is the handler. It is safe for concurrent use.
type Proxy struct {
	cfg     Config
	secrets map[string]Secret
	auth    []byte
	sem     chan struct{}

	mu      stdsync.Mutex
	grants  map[grantKey]grant
	pending map[grantKey]*call

	sshSecrets map[string]SSHSecret
	agent      *sshagent.Agent // the SSH agent of the certificates (nil without SSH secrets)
}

// grantKey names an approval: that of a --secret covers all its hosts (host is empty), that of an --ssh one host.
type grantKey struct{ handle, host string }

// grant is an accepted approval: the value, the allow rules of the decision (AG-16) and the end of the window; for
// an SSH secret the key and the certificate instead of a value (PX-16). confirm is the confirmation code of the
// request that asked (AG-27); a failed approval returns a grant with the code only. The value of a held grant is wiped
// when the window ends, so whoever leaves Proxy.mu takes a clone.
type grant struct {
	value   []byte
	allow   []items.AgentRule
	until   time.Time
	ssh     *sshGrant
	confirm string
	// approver is the device that decided, checked the last time the server confirmed that the approval stands (PX-21).
	approver logs.ID
	checked  time.Time
}

// open reports whether the window is open at now: neither the monotonic nor the wall clock has passed its end. The
// monotonic clock stands still while the host is suspended, the wall clock can be set back (AG-13).
func (g grant) open(now time.Time) bool {
	if !now.Before(g.until) {
		return false
	}
	return now.Round(0).Before(g.until.Round(0))
}

// clone returns the grant with a value of its own, which the caller wipes.
func (g grant) clone() grant {
	g.value = bytes.Clone(g.value)
	return g
}

// call is one approval in flight; concurrent requests for the same grantKey wait for it (PX-5). Its grant has a
// value of its own, wiped when the last waiter took a clone.
type call struct {
	done    chan struct{}
	waiters int // under Proxy.mu, as g and err
	g       grant
	err     error
}

// ErrConfig reports an invalid proxy configuration.
var ErrConfig = errors.New("agentproxy: invalid configuration")

// New checks the configuration and returns the proxy.
func New(cfg Config) (*Proxy, error) {
	if cfg.Token == "" {
		return nil, ErrConfig
	}
	if cfg.Ask == nil {
		return nil, ErrConfig
	}
	if cfg.Confirm == nil {
		return nil, ErrConfig
	}
	if !agent.ValidPurpose(cfg.Purpose) {
		return nil, ErrConfig
	}
	p := &Proxy{cfg: cfg, secrets: map[string]Secret{}, sem: make(chan struct{}, MaxConns),
		grants: map[grantKey]grant{}, pending: map[grantKey]*call{}, sshSecrets: map[string]SSHSecret{}}
	for _, s := range cfg.Secrets {
		if err := checkSecret(s); err != nil {
			return nil, err
		}
		if _, dup := p.secrets[s.Handle]; dup {
			return nil, ErrConfig
		}
		p.secrets[s.Handle] = s
	}
	if err := p.addSSH(cfg.SSH); err != nil {
		return nil, err
	}
	if len(p.secrets) == 0 && len(p.sshSecrets) == 0 {
		return nil, ErrConfig
	}
	if p.cfg.Window == 0 {
		p.cfg.Window = DefaultWindow
	}
	if p.cfg.Timeout == 0 {
		p.cfg.Timeout = DefaultTimeout
	}
	if p.cfg.ConfirmEvery == 0 {
		p.cfg.ConfirmEvery = DefaultConfirm
	}
	if p.cfg.Upstream == nil {
		p.cfg.Upstream = DefaultUpstream(nil)
	}
	if p.cfg.Logger == nil {
		p.cfg.Logger = slog.New(slog.DiscardHandler)
	}
	if p.cfg.Now == nil {
		p.cfg.Now = time.Now
	}
	if len(p.sshSecrets) != 0 {
		p.agent = p.newAgent()
	}
	p.auth = []byte("Basic " + base64.StdEncoding.EncodeToString([]byte("agent:"+cfg.Token)))
	return p, nil
}

// checkSecret checks one configured secret.
func checkSecret(s Secret) error {
	if !items.ValidAgentHandle(s.Handle) {
		return ErrConfig
	}
	if !agent.ValidHosts(s.Hosts) { // one approval covers them all (PX-5)
		return ErrConfig
	}
	if slices.Contains(s.Hosts, SSHHost) {
		return ErrConfig
	}
	if len(s.Headers) == 0 {
		return ErrConfig
	}
	if slices.Contains(s.Headers, "") {
		return ErrConfig
	}
	return nil
}

// validHosts reports whether every host is a valid AG-3 host and none is the reserved SSHHost (PX-14).
func validHosts(hosts []string) bool {
	for _, h := range hosts {
		if !items.ValidAgentHost(h) {
			return false
		}
		if h == SSHHost {
			return false
		}
	}
	return true
}

// DefaultUpstream is the upstream transport of PX-6: HTTPS with TLS 1.2 or newer and the given roots (nil: the
// system roots), no proxy from the environment, no compression, a 30-second response-header timeout.
func DefaultUpstream(dial func(ctx context.Context, network, addr string) (net.Conn, error)) *http.Transport {
	t := &http.Transport{Proxy: nil, DisableCompression: true, ResponseHeaderTimeout: 30 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second, ForceAttemptHTTP2: true, MaxIdleConnsPerHost: 4,
		IdleConnTimeout: 90 * time.Second}
	t.TLSClientConfig = tlsConfig()
	if dial != nil {
		t.DialContext = dial
	}
	return t
}

// outcome is the result of one proxied request for the log line (PX-9).
type outcome struct {
	status  int
	result  string
	handles []string
}

// ServeHTTP implements http.Handler.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	select {
	case p.sem <- struct{}{}:
		defer func() { <-p.sem }()
	default:
		http.Error(w, "too many connections", http.StatusServiceUnavailable)
		return
	}
	o := p.serve(w, r)
	p.cfg.Logger.Info("request", "method", r.Method, "host", hostOf(r), "handles", o.handles, "outcome", o.result,
		"status", o.status)
}

// Socket returns the handler of the HTTP socket (PX-20): a request in origin form, as a tool sends it that speaks HTTP
// to a unix socket in place of TLS to the host (gh, curl), is served as the proxy request for its Host header. The
// socket's peer check stands for the proxy token.
func (p *Proxy) Socket() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = r.Clone(r.Context())
		r.Header.Set("Proxy-Authorization", string(p.auth))
		if strings.HasPrefix(r.RequestURI, "/") {
			r.URL.Scheme, r.URL.Host = "http", r.Host
		}
		p.ServeHTTP(w, r)
	})
}

// hostOf returns the target host of a request for the log line (no path, no query).
func hostOf(r *http.Request) string {
	if r.URL == nil {
		return ""
	}
	return r.URL.Host
}

// refuse answers a request with a status and a fixed text.
func refuse(w http.ResponseWriter, status int, result, text string, handles []string) outcome {
	http.Error(w, text, status)
	return outcome{status: status, result: result, handles: handles}
}

// serve runs PX-2…PX-8 for one request.
func (p *Proxy) serve(w http.ResponseWriter, r *http.Request) outcome {
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("Proxy-Authorization")), p.auth) != 1 {
		w.Header().Set("Proxy-Authenticate", `Basic realm="symbolon-proxy"`)
		return refuse(w, http.StatusProxyAuthRequired, "refused", "proxy authentication required", nil)
	}
	if r.Method == http.MethodConnect {
		return refuse(w, http.StatusMethodNotAllowed, "refused", "use http:// URLs: the proxy forwards them over HTTPS", nil)
	}
	host, ok := targetHost(r)
	if !ok {
		return refuse(w, http.StatusBadRequest, "refused", "only absolute http:// requests", nil)
	}
	if host == SSHHost {
		return p.serveSSH(w, r)
	}
	if !p.anySecretFor(host) {
		return refuse(w, http.StatusForbidden, "denied", "host not allowed", nil)
	}
	uses, err := p.placeholders(r, host)
	if err != nil {
		return refuse(w, http.StatusBadRequest, "refused", err.Error(), nil)
	}
	handles := slices.Sorted(maps.Keys(uses))
	values := map[string][]byte{}
	defer func() {
		for _, v := range values {
			wipe(v)
		}
	}()
	for _, h := range handles {
		g, err := p.value(r.Context(), grantKey{handle: h}, p.secrets[h].Hosts, purposeOf(r, p.cfg.Purpose))
		if err != nil {
			return p.approvalFailed(w, err, handles, h, g.confirm)
		}
		values[h] = g.value
		addConfirm(w, h, g.confirm) // on every answer from here on, the 403 of a request outside the rules too
		if err := permitted(r, g.allow); err != nil {
			return refuse(w, http.StatusForbidden, "denied", err.Error(), handles)
		}
	}
	return p.forward(w, r, host, uses, values, handles)
}

// addConfirm adds "handle=code" to the answer's ConfirmHeader (PX-19); nothing without a code (no request stored).
func addConfirm(w http.ResponseWriter, handle, code string) {
	if code == "" {
		return
	}
	w.Header().Add(ConfirmHeader, handle+"="+code)
}

// overrideHeaders let some frameworks treat a request as another method; a request using a secret with allow rules
// must not carry them (PX-13).
var overrideHeaders = []string{"x-http-method-override", "x-http-method", "x-method-override"}

// overrides reports whether a header name is one of overrideHeaders. Servers that pass headers on as CGI variables
// (CGI, WSGI, PHP) do not tell "_" from "-", so neither does this.
func overrides(name string) bool {
	return slices.Contains(overrideHeaders, strings.ReplaceAll(strings.ToLower(name), "_", "-"))
}

// errRules is the answer to a request outside the allow rules of a decision (PX-13).
var errRules = errors.New("request not allowed by the agent record's rules")

// permitted checks a request against the allow rules of a decision (AG-16, PX-13): the method and the escaped path
// exactly as forwarded, and no method-override header when there are rules.
func permitted(r *http.Request, allow []items.AgentRule) error {
	if len(allow) == 0 {
		return nil
	}
	for name := range r.Header {
		if overrides(name) {
			return errRules
		}
	}
	if !agent.Permits(allow, r.Method, r.URL.EscapedPath()) {
		return errRules
	}
	return nil
}

// approvalFailed answers a request whose approval for handle failed (failure); the answers a device could have
// decided name the request's confirmation code (PX-19).
func (p *Proxy) approvalFailed(w http.ResponseWriter, err error, handles []string, handle, code string) outcome {
	status, result, text, decided := failure(err)
	if decided {
		addConfirm(w, handle, code)
	}
	return refuse(w, status, result, text, handles)
}

// failure classifies a failed approval: 403 denied or a TOTP code (released in plain mode only, AG-25), 504 no
// decision, 502 anything else (a broker restarted around the approval is named: asking again helps). decided reports whether the human could have answered the request (the first
// three: the code identifies it, PX-19).
func failure(err error) (status int, result, text string, decided bool) {
	switch {
	case errors.Is(err, agent.ErrDenied):
		return http.StatusForbidden, "denied", "the owner denied the request", true
	case errors.Is(err, agent.ErrTOTPMode):
		return http.StatusForbidden, "refused",
			"the secret is a TOTP code, released only in plain mode (symbolon agent request)", true
	case errors.Is(err, agentclient.ErrTimeout):
		return http.StatusGatewayTimeout, "timeout", "no decision in time", true
	case errors.Is(err, agentclient.ErrBrokerRestarted):
		return http.StatusBadGateway, "refused", agentclient.ErrBrokerRestarted.Error(), false
	}
	return http.StatusBadGateway, "refused", "approval failed", false
}

// targetHost returns the normalised host of an absolute http:// request (AG-3): lowercase, the default ports 80
// and 443 removed; ok is false for anything else.
func targetHost(r *http.Request) (string, bool) {
	if !r.URL.IsAbs() {
		return "", false
	}
	if r.URL.Scheme != "http" {
		return "", false
	}
	if r.URL.User != nil {
		return "", false
	}
	host := strings.ToLower(r.URL.Host)
	host = strings.TrimSuffix(host, ":80")
	host = strings.TrimSuffix(host, ":443")
	if !items.ValidAgentHost(host) {
		return "", false
	}
	return host, true
}

// anySecretFor reports whether a configured secret allows the host.
func (p *Proxy) anySecretFor(host string) bool {
	for _, s := range p.secrets {
		if slices.Contains(s.Hosts, host) {
			return true
		}
	}
	return false
}

// purposeOf returns the purpose header of a request, else the default.
func purposeOf(r *http.Request, def string) string {
	if v := r.Header.Get(PurposeHeader); v != "" {
		return v
	}
	return def
}

// errPlaceholder is the answer to a placeholder in the wrong place (PX-4).
var errPlaceholder = errors.New("placeholder not allowed here")

// placeholders finds the placeholders of a request (PX-4): none in the URL; in headers only those allowed for
// their handle at this host. It returns the headers to rewrite per handle.
func (p *Proxy) placeholders(r *http.Request, host string) (map[string][]string, error) {
	if inURL(r) {
		return nil, errPlaceholder
	}
	uses := map[string][]string{}
	n := 0
	for name, vals := range r.Header {
		for _, v := range vals {
			for _, h := range findPlaceholders(name, v) {
				if err := p.allowed(h, name, host); err != nil {
					return nil, err
				}
				n++
				if !slices.Contains(uses[h], name) {
					uses[h] = append(uses[h], name)
				}
			}
		}
	}
	if n > MaxPlaceholders {
		return nil, errPlaceholder
	}
	return uses, nil
}

// findPlaceholders returns the handles of the placeholders in a header value, for Authorization: Basic inside the
// decoded credentials too.
func findPlaceholders(name, v string) []string {
	var out []string
	for _, m := range placeholderRE.FindAllStringSubmatch(v, -1) {
		out = append(out, m[1])
	}
	if name != "Authorization" {
		return out
	}
	creds, ok := basicCredentials(v)
	if !ok {
		return out
	}
	for _, m := range placeholderRE.FindAllStringSubmatch(creds, -1) {
		out = append(out, m[1])
	}
	return out
}

// basicCredentials decodes the credentials of a Basic authorization value.
func basicCredentials(v string) (string, bool) {
	enc, ok := basicEncoded(v)
	if !ok {
		return "", false
	}
	b, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return "", false
	}
	return string(b), true
}

// allowed checks one placeholder use: a configured handle, the host allowed for it, the header allowed for it.
func (p *Proxy) allowed(handle, header, host string) error {
	s, ok := p.secrets[handle]
	if !ok {
		return errPlaceholder
	}
	if !slices.Contains(s.Hosts, host) {
		return errPlaceholder
	}
	if !slices.Contains(s.Headers, textproto.CanonicalMIMEHeaderKey(header)) {
		return errPlaceholder
	}
	return nil
}

// value returns the grant k for the hosts: a held grant whose window is open, else a new approval (PX-5, PX-7); for an
// SSH secret (k has a host) the approval asks for a certificate of a new key (PX-15). Concurrent callers for the same k
// share one approval. The value belongs to the caller, who wipes it.
func (p *Proxy) value(ctx context.Context, k grantKey, hosts []string, purpose string) (grant, error) {
	p.mu.Lock()
	if g, ok := p.grants[k]; ok {
		if g.open(p.cfg.Now()) {
			g = g.clone()
			p.mu.Unlock()
			return g, nil
		}
		wipe(g.value)
		delete(p.grants, k)
	}
	if c, ok := p.pending[k]; ok {
		c.waiters++
		p.mu.Unlock()
		return p.wait(ctx, c)
	}
	c := &call{done: make(chan struct{})}
	p.pending[k] = c
	p.mu.Unlock()

	params := agent.Params{Handle: k.handle, Hosts: hosts, Mode: agent.ModeProxy,
		Window: uint64(p.cfg.Window / time.Second), Purpose: purpose} //nolint:gosec // G115: a negative window wraps above items.MaxAgentWindow and core/agent refuses it
	var key *crypto.SSHKey
	if k.host != "" {
		key = newSSHKey()
		params.SSHKey = key.PublicBlob()
	}
	created := func(r *agent.Request) {
		p.cfg.Logger.Info("approval requested", "handle", k.handle, "hosts", hosts, "confirm", r.ConfirmCode())
	}
	r, d, err := p.cfg.Ask(context.WithoutCancel(ctx), params, p.cfg.Timeout, created)
	var g grant
	if err == nil {
		g, err = p.accepted(k, key, r, d)
	}
	if r != nil {
		g.confirm = r.ConfirmCode()
	}
	p.mu.Lock()
	delete(p.pending, k)
	if err == nil {
		p.grants[k] = g
	}
	c.g, c.err = g.clone(), err
	if c.waiters == 0 {
		wipe(c.g.value)
	}
	g = g.clone()
	p.mu.Unlock()
	if g.ssh != nil {
		p.reload() // before anyone learns of the grant: the certificate is in the agent when the answer arrives
	}
	if err == nil {
		time.AfterFunc(g.until.Sub(p.cfg.Now()), p.expire)
		time.AfterFunc(p.cfg.ConfirmEvery, func() { p.confirm(k, g.confirm) })
	}
	close(c.done)
	return g, err
}

// accepted turns an approval into a grant: the value, or for a request with a key the key, the certificate and the
// host keys of the broker's SSH token (PX-16, checked as AG-21 once more).
func (p *Proxy) accepted(k grantKey, key *crypto.SSHKey, r *agent.Request, d *agent.Decision) (grant, error) {
	now := p.cfg.Now()
	g := grant{approver: d.Approver, checked: now}
	g.until = now.Add(time.Duration(d.Window) * time.Second) //nolint:gosec // G115: ≤ items.MaxAgentWindow
	if key == nil {
		g.value, g.allow = d.Value, d.Allow
		return g, nil
	}
	tok, info, err := agent.OpenSSHToken(r, d.Value)
	if err != nil {
		return grant{}, err
	}
	p.cfg.Logger.Info("ssh certificate", "handle", k.handle, "host", k.host, "key", key.Fingerprint(),
		"serial", info.Serial, "principals", info.Principals, "valid_before", info.ValidBefore,
		"expires", g.until.Unix())
	g.ssh = &sshGrant{key: key, cert: info.Blob, hosts: tok.Hosts, comment: "symbolon-proxy " + k.handle + "@" + k.host}
	return g, nil
}

// confirm checks that the approval of a held grant still stands and drops it otherwise (PX-21): when the server refuses
// the agent, when the approving device is no longer active, and when the server has not answered for MaxUnconfirmed. It
// runs every Config.ConfirmEvery while the window is open; code tells the approval from a later one for the same k.
func (p *Proxy) confirm(k grantKey, code string) {
	p.expire()
	p.mu.Lock()
	g := p.grants[k]
	p.mu.Unlock()
	if g.confirm != code { // the window ended
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), confirmTimeout)
	defer cancel()
	err := p.cfg.Confirm(ctx, g.approver)
	now := p.cfg.Now()
	if err == nil {
		g.checked = now
	} else if !errors.Is(err, machine.ErrUnreachable) || now.Sub(g.checked) >= MaxUnconfirmed {
		p.cfg.Logger.Info("approval dropped", "handle", k.handle, "confirm", code, "reason", err.Error())
		g.until = time.Time{}
	}
	p.mu.Lock()
	if p.grants[k].confirm == code {
		p.grants[k] = g
	}
	p.mu.Unlock()
	p.expire()
	time.AfterFunc(p.cfg.ConfirmEvery, func() { p.confirm(k, code) })
}

// wait waits for an approval in flight, of which the caller is counted as a waiter.
func (p *Proxy) wait(ctx context.Context, c *call) (grant, error) {
	var ended error
	select {
	case <-c.done:
	case <-ctx.Done():
		ended = ctx.Err()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	g, err := c.g.clone(), c.err
	c.waiters--
	if c.waiters == 0 {
		wipe(c.g.value)
	}
	if ended != nil {
		wipe(g.value)
		return grant{}, ended
	}
	return g, err
}

// wipe overwrites a value that is no longer used.
func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// hopHeaders are removed before forwarding (RFC 9110 §7.6.1) together with the proxy's own headers.
var hopHeaders = []string{"Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Proxy-Connection",
	"Te", "Trailer", "Transfer-Encoding", "Upgrade", PurposeHeader}

// forward sends the request with the values injected and copies the response with the values redacted (PX-6, PX-8).
func (p *Proxy) forward(w http.ResponseWriter, r *http.Request, host string, uses map[string][]string,
	values map[string][]byte, handles []string) outcome {
	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.URL.Scheme, out.URL.Host, out.Host = "https", host, host
	for _, f := range strings.Split(r.Header.Get("Connection"), ",") {
		out.Header.Del(strings.TrimSpace(f))
	}
	for _, h := range hopHeaders {
		out.Header.Del(h)
	}
	out.Header.Set("Accept-Encoding", "identity")
	sent := map[string][]string{} // the header values as the agent sent them
	for _, names := range uses {
		for _, name := range names {
			sent[name] = slices.Clone(out.Header.Values(name))
		}
	}
	for h, names := range uses {
		for _, name := range names {
			vals := out.Header.Values(name)
			for i, v := range vals {
				vals[i] = inject(name, v, h, values[h])
			}
		}
	}
	// Before the request leaves: what is redacted must not depend on anything that changes while it is under way.
	var set redactions
	defer set.wipe()
	for _, h := range handles {
		set.add(string(values[h]), Placeholder(h))
	}
	for name, orig := range sent {
		for i, v := range out.Header.Values(name) {
			set.add(v, orig[i]) // the whole injected header value
			set.addBasic(v, orig[i])
		}
	}
	vals, repl := set.sorted()
	res, err := p.cfg.Upstream.RoundTrip(out)
	if err != nil {
		return refuse(w, http.StatusBadGateway, "refused", "upstream unreachable", handles)
	}
	defer func() { _ = res.Body.Close() }()
	if encoded(res.Header.Get("Content-Encoding")) {
		return refuse(w, http.StatusBadGateway, "refused", "encoded response refused", handles)
	}
	for name, vs := range res.Header {
		if slices.Contains(hopHeaders, name) {
			continue
		}
		if name == ConfirmHeader {
			continue // only the proxy names codes (PX-19), set before forwarding
		}
		for _, v := range vs {
			w.Header().Add(name, redactString(v, vals, repl))
		}
	}
	w.Header().Del("Content-Length") // the redaction may change the length
	w.WriteHeader(res.StatusCode)
	red := newRedactor(w, vals, repl)
	if len(vals) == 0 {
		_, _ = io.Copy(w, res.Body)
		return outcome{status: res.StatusCode, result: "forwarded", handles: handles}
	}
	_, _ = io.Copy(red, res.Body)
	_ = red.Close()
	return outcome{status: res.StatusCode, result: "forwarded", handles: handles}
}

// encoded reports whether a Content-Encoding is anything but identity (PX-8).
func encoded(ce string) bool {
	if ce == "" {
		return false
	}
	return !strings.EqualFold(ce, "identity")
}

// inURL reports whether a placeholder appears in the request target, raw or percent-decoded (PX-4).
func inURL(r *http.Request) bool {
	for _, s := range []string{r.RequestURI, r.URL.Path, r.URL.RawQuery, r.URL.Fragment} {
		if strings.Contains(s, PlaceholderPrefix) {
			return true
		}
		d, err := url.QueryUnescape(s)
		if err != nil {
			continue // not decodable: the raw form was checked
		}
		if strings.Contains(d, PlaceholderPrefix) {
			return true
		}
	}
	return false
}

// inject replaces the placeholder of a handle in a header value by the value; in Basic credentials inside the
// decoded form.
func inject(name, v, handle string, value []byte) string {
	ph := Placeholder(handle)
	v = strings.ReplaceAll(v, ph, string(value))
	if name != "Authorization" {
		return v
	}
	creds, ok := basicCredentials(v)
	if !ok {
		return v
	}
	if !strings.Contains(creds, ph) {
		return v
	}
	creds = strings.ReplaceAll(creds, ph, string(value))
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(creds))
}
