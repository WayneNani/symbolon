package sshagent

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
)

// Limits (SA-11).
const (
	MaxConnections = 64
	IdleTimeout    = 10 * time.Minute
	ReadTimeout    = 10 * time.Second
	MaxBindings    = 16
	// MaxWaiting is the number of requests that may wait for the confirmation dialog besides the one shown.
	MaxWaiting = 8
	// ConfirmCache is how long a "for 10 minutes" answer holds (SA-18).
	ConfirmCache = 10 * time.Minute
)

// Error is the type of the errors of this package.
type Error string

// Error implements the error interface.
func (e Error) Error() string { return string(e) }

const (
	// ErrMessage reports a frame of length 0 or above MaxMessage; the connection is closed without an answer.
	ErrMessage Error = "sshagent: message length out of range"
	// ErrTooManyConnections reports that MaxConnections connections are being served.
	ErrTooManyConnections Error = "sshagent: too many connections"
)

// Conn is one client connection. The caller closes it after Serve returns. SetDeadline bounds the next reads and
// writes (net.Conn semantics).
type Conn interface {
	io.Reader
	io.Writer
	SetDeadline(t time.Time) error
}

// Peer describes the process on the other side of a connection, as far as the transport knows it (best effort,
// display only: never a basis for a decision, SA-18).
type Peer struct {
	UID     int
	PID     int
	Program string
}

// Signer signs with one key; alg is one of crypto.SSHSignatureAlgorithms of the key type. It returns the wire
// encoding of the signature.
type Signer interface {
	Sign(data []byte, alg string) ([]byte, error)
}

// Key is a key handed to the agent: its public key blob, the key comment, the effective policy and the signer.
type Key struct {
	Blob    []byte
	Comment string
	Policy  Policy
	Signer  Signer
}

// Decision is the answer of a confirmation dialog.
type Decision int

const (
	// Deny refuses the request (also the answer to a timeout).
	Deny Decision = iota
	// Once allows this request.
	Once
	// TenMinutes allows this request and the same kind of request for ConfirmCache (SA-18).
	TenMinutes
)

// Confirmer shows a confirmation dialog. It returns Deny when the user does not answer in time.
type Confirmer interface {
	Confirm(ctx context.Context, r Request) Decision
}

// Request is what a confirmation dialog shows (SA-18).
type Request struct {
	Fingerprint string
	Comment     string
	Kind        crypto.SSHSignKind
	User        string
	Namespace   string
	Destination string // fingerprint of the destination host key; "" without a binding
	Forwarded   bool
	Unbound     bool
	Program     string
}

// Event is one entry of the local signature log (SA-20).
type Event struct {
	Time        time.Time
	Fingerprint string
	Kind        crypto.SSHSignKind // 0: the data was not recognised
	User        string
	Namespace   string
	Destination string
	Forwarded   bool
	Program     string
	Allowed     bool
	Reason      string // why a request was refused
}

// Config configures an Agent.
type Config struct {
	// Now is the clock of every deadline, the lifetime and the confirmation cache.
	Now func() time.Time
	// Confirmer shows confirmation dialogs; nil refuses every request that needs one.
	Confirmer Confirmer
	// Log receives one event per sign request that names a loaded key; nil discards them.
	Log func(Event)
	// Lifetime locks the agent this long after each Load; 0 (or less) means no lifetime.
	Lifetime time.Duration
	// Refresh runs before every sign request (for example a sync that may Load or Lock); nil skips it.
	Refresh func(ctx context.Context)
}

// loaded is a key with its fingerprint and type.
type loaded struct {
	Key
	fp, typ string
}

// cacheKey identifies a confirmation that holds for ConfirmCache: key, kind, namespace, destination (SA-18).
type cacheKey struct {
	fp   string
	kind crypto.SSHSignKind
	ns   string
	dest string
}

// Agent is the agent state shared by all connections: keys, lock, lifetime, confirmation cache and dialog.
type Agent struct {
	cfg     Config
	mu      sync.Mutex
	keys    []*loaded
	locked  bool
	lockAt  time.Time
	conns   int
	waiting int
	cache   map[cacheKey]time.Time
	dialog  chan struct{}
}

// New returns a locked agent without keys.
func New(cfg Config) *Agent {
	return &Agent{cfg: cfg, locked: true, cache: map[cacheKey]time.Time{}, dialog: make(chan struct{}, 1)}
}

// Load replaces the keys and unlocks the agent; the lifetime starts again. Keys whose blob is not an allowed
// public key are skipped, a blob given twice is loaded once. Cached confirmations of keys that are no longer loaded
// are dropped. It returns the number of loaded keys.
func (a *Agent) Load(keys []Key) int {
	var out []*loaded
	for _, k := range keys {
		fp, err := crypto.SSHFingerprint(k.Blob)
		if err != nil {
			continue
		}
		if slices.ContainsFunc(out, func(l *loaded) bool { return bytes.Equal(l.Blob, k.Blob) }) {
			continue
		}
		out = append(out, &loaded{Key: k, fp: fp, typ: string(newReader(k.Blob).str())})
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.keys, a.locked, a.lockAt = out, false, time.Time{}
	if a.cfg.Lifetime > 0 {
		a.lockAt = a.cfg.Now().Add(a.cfg.Lifetime)
	}
	for ck := range a.cache {
		if !slices.ContainsFunc(out, func(l *loaded) bool { return l.fp == ck.fp }) {
			delete(a.cache, ck)
		}
	}
	return len(out)
}

// Lock drops every key and every cached confirmation (SA-19).
func (a *Agent) Lock() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.lock()
}

func (a *Agent) lock() {
	a.keys, a.locked, a.lockAt = nil, true, time.Time{}
	clear(a.cache)
}

// Locked reports whether the agent is locked (the lifetime counts).
func (a *Agent) Locked() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.expire()
	return a.locked
}

// expire locks the agent when its lifetime has ended. Callers hold mu.
func (a *Agent) expire() {
	if a.lockAt.IsZero() {
		return
	}
	if a.cfg.Now().Before(a.lockAt) {
		return
	}
	a.lock()
}

// snapshot returns the loaded keys (none when locked).
func (a *Agent) snapshot() []*loaded {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.expire()
	return a.keys
}

// enter counts a connection; it fails at MaxConnections.
func (a *Agent) enter() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.conns >= MaxConnections {
		return false
	}
	a.conns++
	return true
}

func (a *Agent) leave() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.conns--
}

// binding is one verified session-bind of a connection.
type binding struct {
	host      crypto.SSHHost
	sid       []byte
	forwarded bool
}

// session is the state of one connection.
type session struct {
	peer  Peer
	binds []binding
}

// Serve answers the requests of one connection until it ends (nil), a frame is out of range (ErrMessage), a read or
// write fails or ctx ends. The caller closes c.
func (a *Agent) Serve(ctx context.Context, c Conn, peer Peer) error {
	if !a.enter() {
		return ErrTooManyConnections
	}
	defer a.leave()
	s := &session{peer: peer}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		msg, err := a.read(c)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := a.write(c, a.handle(ctx, s, msg)); err != nil {
			return err
		}
	}
}

// read reads one frame: the length within IdleTimeout, the rest within ReadTimeout. The length is checked before
// the message is allocated.
func (a *Agent) read(c Conn) ([]byte, error) {
	if err := c.SetDeadline(a.cfg.Now().Add(IdleTimeout)); err != nil {
		return nil, err
	}
	var h [4]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(h[:])
	if n == 0 {
		return nil, ErrMessage
	}
	if n > MaxMessage {
		return nil, ErrMessage
	}
	if err := c.SetDeadline(a.cfg.Now().Add(ReadTimeout)); err != nil {
		return nil, err
	}
	msg := make([]byte, n)
	if _, err := io.ReadFull(c, msg); err != nil {
		return nil, unexpected(err)
	}
	return msg, nil
}

// unexpected turns the end of input inside a frame into io.ErrUnexpectedEOF.
func unexpected(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

func (a *Agent) write(c Conn, b []byte) error {
	if err := c.SetDeadline(a.cfg.Now().Add(ReadTimeout)); err != nil {
		return err
	}
	_, err := c.Write(b)
	return err
}

var failure = frame(msgFailure, nil)

// handle answers one message (SA-9).
func (a *Agent) handle(ctx context.Context, s *session, msg []byte) []byte {
	body := msg[1:]
	switch msg[0] {
	case msgRequestIdentities:
		return a.identities(s, body)
	case msgSignRequest:
		return a.signRequest(ctx, s, body)
	case msgExtension:
		return a.extension(s, body)
	}
	return failure
}

// identities lists the keys permitted on this connection with their comments (SA-13, SA-16).
func (a *Agent) identities(s *session, body []byte) []byte {
	if len(body) != 0 {
		return failure
	}
	var list []byte
	n := uint32(0)
	for _, k := range a.snapshot() {
		if !s.permitted(k) {
			continue
		}
		list = appendString(list, k.Blob)
		list = appendString(list, []byte(identityComment(k.Comment, k.fp)))
		n++
	}
	return frame(msgIdentitiesAnswer, append(binary.BigEndian.AppendUint32(nil, n), list...))
}

// permitted applies the rules per hop (SA-13): a forwarding binding needs forwarding, a restricted key needs every
// binding's host among its destinations.
func (s *session) permitted(k *loaded) bool {
	for _, b := range s.binds {
		if b.forwarded {
			if !k.Policy.Forwarding {
				return false
			}
		}
		if k.Policy.Restricted {
			if !hostAllowed(k.Policy.Hosts, b.host) {
				return false
			}
		}
	}
	return true
}

// forwarded reports whether the connection has a forwarding binding.
func (s *session) forwarded() bool {
	return slices.ContainsFunc(s.binds, func(b binding) bool { return b.forwarded })
}

// extension answers SSH_AGENTC_EXTENSION: session-bind and query; other names get SSH_AGENT_EXTENSION_FAILURE.
func (a *Agent) extension(s *session, body []byte) []byte {
	r := newReader(body)
	name := string(r.str())
	if !r.ok {
		return failure
	}
	switch name {
	case extSessionBind:
		return a.bind(s, r.b)
	case extQuery:
		return query(r.b)
	}
	return frame(msgExtensionFailure, nil)
}

// query answers with the supported extension names.
func query(rest []byte) []byte {
	if len(rest) != 0 {
		return failure
	}
	var b []byte
	for _, n := range []string{extQuery, extSessionBind, ExtSymbolon} {
		b = appendString(b, []byte(n))
	}
	return frame(msgSuccess, b)
}

// bind records a session binding (SA-12): at most MaxBindings, none after an authentication binding, an identifier
// already recorded only again with the same host key and flag.
func (a *Agent) bind(s *session, body []byte) []byte {
	r := newReader(body)
	host, sid, sig := r.str(), r.str(), r.str()
	fwd := r.byte1()
	if !r.done() {
		return failure
	}
	if fwd > 1 {
		return failure
	}
	if len(s.binds) >= MaxBindings {
		return failure
	}
	h, err := crypto.VerifySSHSessionBind(host, sid, sig, uint64(a.cfg.Now().Unix())) //nolint:gosec // G115: clock
	if err != nil {
		return failure
	}
	b := binding{host: h, sid: sid, forwarded: fwd == 1}
	for _, x := range s.binds {
		if !x.forwarded {
			return failure
		}
		if bytes.Equal(x.sid, sid) {
			return rebind(x, b)
		}
	}
	s.binds = append(s.binds, b)
	return frame(msgSuccess, nil)
}

// rebind answers a binding of an identifier already recorded: success without a new record only for the same host
// key and flag.
func rebind(old, b binding) []byte {
	if old.forwarded != b.forwarded {
		return failure
	}
	if !bytes.Equal(old.host.Blob, b.host.Blob) {
		return failure
	}
	return frame(msgSuccess, nil)
}

// signRequest parses SSH_AGENTC_SIGN_REQUEST and signs.
func (a *Agent) signRequest(ctx context.Context, s *session, body []byte) []byte {
	r := newReader(body)
	blob, data := r.str(), r.str()
	flags := r.u32()
	if !r.done() {
		return failure
	}
	if a.cfg.Refresh != nil {
		a.cfg.Refresh(ctx)
	}
	k := a.find(blob)
	if k == nil {
		return failure
	}
	ev := Event{Time: a.cfg.Now(), Fingerprint: k.fp, Forwarded: s.forwarded(), Program: s.peer.Program}
	sig, reason := a.sign(ctx, s, k, data, flags, &ev)
	ev.Allowed = reason == ""
	ev.Reason = reason
	if a.cfg.Log != nil {
		a.cfg.Log(ev)
	}
	if sig == nil {
		return failure
	}
	return frame(msgSignResponse, appendString(nil, sig))
}

// find returns the loaded key of a blob, nil if there is none (or the agent is locked).
func (a *Agent) find(blob []byte) *loaded {
	for _, k := range a.snapshot() {
		if bytes.Equal(k.Blob, blob) {
			return k
		}
	}
	return nil
}

// sign applies SA-13…SA-15 and SA-18 to a request and signs; it returns the signature or the reason of a refusal.
func (a *Agent) sign(ctx context.Context, s *session, k *loaded, data []byte, flags uint32, ev *Event) ([]byte, string) {
	alg, ok := algorithm(k.typ, flags, k.Policy.SHA1)
	if !ok {
		return nil, "algorithm"
	}
	d, err := crypto.ClassifySSHSignData(data)
	if err != nil {
		return nil, "sign data"
	}
	ev.Kind, ev.User, ev.Namespace, ev.Destination = d.Kind, d.User, d.Namespace, s.destination()
	if !s.permitted(k) {
		return nil, "destination"
	}
	confirm, reason := s.check(k, d)
	if reason != "" {
		return nil, reason
	}
	if confirm {
		if !a.confirmed(ctx, s, k, d) {
			return nil, "not confirmed"
		}
	}
	if a.find(k.Blob) == nil {
		return nil, "locked"
	}
	sig, err := k.Signer.Sign(data, alg)
	if err != nil {
		return nil, "signer"
	}
	return sig, ""
}

// destination returns the fingerprint of the last binding's host key ("" without a binding).
func (s *session) destination() string {
	if len(s.binds) == 0 {
		return ""
	}
	fp, _ := crypto.SSHFingerprint(s.binds[len(s.binds)-1].host.Key) // verified host keys always parse
	return fp
}

// check evaluates the signed data against the connection and the key (SA-14). It returns whether a confirmation is
// needed or the reason of a refusal.
func (s *session) check(k *loaded, d crypto.SSHSignData) (bool, string) {
	if d.Kind == crypto.SSHSignSSHSIG {
		if !slices.Contains(k.Policy.Namespaces, d.Namespace) {
			return false, "namespace"
		}
		return k.Policy.Confirm, ""
	}
	if !bytes.Equal(d.KeyBlob, k.Blob) {
		return false, "key blob"
	}
	if len(s.binds) == 0 {
		if k.Policy.Restricted {
			return false, "no binding"
		}
		return true, ""
	}
	last := s.binds[len(s.binds)-1]
	if last.forwarded {
		return false, "forwarding hop"
	}
	if !bytes.Equal(d.SessionID, last.sid) {
		return false, "session"
	}
	if !d.Hostbound {
		return k.Policy.Confirm, ""
	}
	if !bytes.Equal(d.HostKey, last.host.Blob) {
		return false, "host key"
	}
	return k.Policy.Confirm, ""
}

// confirmed asks for a confirmation unless a cached one holds (SA-18): one dialog at a time, at most MaxWaiting
// waiting; the cache is never used or filled for forwarded requests.
func (a *Agent) confirmed(ctx context.Context, s *session, k *loaded, d crypto.SSHSignData) bool {
	if a.cfg.Confirmer == nil {
		return false
	}
	fwd := s.forwarded()
	ck := cacheKey{fp: k.fp, kind: d.Kind, ns: d.Namespace, dest: s.destination()}
	if !a.queue() {
		return false
	}
	defer a.dequeue()
	select {
	case a.dialog <- struct{}{}:
	case <-ctx.Done():
		return false
	}
	defer func() { <-a.dialog }()
	if a.cached(ck, fwd) {
		return true
	}
	r := Request{Fingerprint: k.fp, Comment: identityComment(k.Comment, k.fp), Kind: d.Kind, User: d.User,
		Namespace: d.Namespace, Destination: ck.dest, Forwarded: fwd, Unbound: len(s.binds) == 0,
		Program: s.peer.Program}
	dec := a.cfg.Confirmer.Confirm(ctx, r)
	if dec == Deny {
		return false
	}
	if dec == TenMinutes {
		a.remember(ck, fwd)
	}
	return true
}

func (a *Agent) queue() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.waiting > MaxWaiting {
		return false
	}
	a.waiting++
	return true
}

func (a *Agent) dequeue() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.waiting--
}

// cached reports whether an unexpired cached confirmation holds; forwarded requests never use the cache.
func (a *Agent) cached(ck cacheKey, fwd bool) bool {
	if fwd {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cfg.Now().Before(a.cache[ck]) // an absent entry is the zero time
}

// remember caches a confirmation; forwarded requests are never cached.
func (a *Agent) remember(ck cacheKey, fwd bool) {
	if fwd {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cache[ck] = a.cfg.Now().Add(ConfirmCache)
}

// Prompt returns the text of a confirmation dialog. Values from the client (user, program) are shown with
// non-printable characters replaced and truncated.
func (r Request) Prompt() string {
	var b strings.Builder
	b.WriteString("Allow the SSH key " + clean(r.Comment) + " (" + r.Fingerprint + ")")
	if r.Kind == crypto.SSHSignSSHSIG {
		b.WriteString(" to sign data in the namespace \"" + r.Namespace + "\"")
	} else {
		b.WriteString(" to log in as \"" + clean(r.User) + "\"")
		if r.Destination != "" {
			b.WriteString(" to the host " + r.Destination)
		}
	}
	b.WriteString("?")
	if r.Unbound {
		b.WriteString("\nThe client did not bind the session (older ssh, PuTTY, other tools): the destination is unknown.")
	}
	if r.Forwarded {
		b.WriteString("\nThe request was forwarded from another host.")
	}
	if r.Program != "" {
		b.WriteString("\nRequested by: " + clean(r.Program))
	}
	return b.String()
}

// clean replaces non-printable bytes and truncates to 128 bytes.
func clean(s string) string {
	b := []byte(s)
	b = b[:min(len(b), MaxComment)]
	for i := range b {
		if !printable(b[i]) {
			b[i] = '?'
		}
	}
	return string(b)
}
