// Package agent implements approval per use for AI agents (spec/23-ai-agents.md, AP 4.6): the request an agent
// identity signcrypts to the account identity (AG-7), the device's checks against the agent record before the human
// is asked (AG-9), the signed decision with the value for the agent bundle the record pins (AG-11), and the agent
// side's check of the decision against its own pending request (AG-12). It is a strict package without I/O:
// callers pass validated account logs, records from validated vaults, keys and the clock.
//
// The server is an adversary: everything it relays is a signcrypted envelope whose context names the account, the
// agent and the request, and every decoder here is strict (size limits before decoding, canonical CBOR without
// unknown keys, version 1, ranges). No decision depends on a time the server reports.
package agent

import (
	"bytes"
	"strings"
	"unicode"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/text"
)

// Error is the type of every error returned by this package.
type Error string

// Error implements the error interface.
func (e Error) Error() string { return string(e) }

const (
	// ErrInvalid reports request parameters out of range (AG-7): handle, host, mode, window, purpose or clock.
	ErrInvalid Error = "agent: invalid request parameters"
	// ErrMalformed reports a request or decision that does not decode strictly or names other ids than expected.
	ErrMalformed Error = "agent: malformed request or decision"
	// ErrKid reports an agent bundle whose kid is not the one the agent record pins (AG-9).
	ErrKid Error = "agent: the agent's key is not the one compared at registration"
	// ErrRecordExpired reports an agent record at or after its expiry by the device's clock (AG-5).
	ErrRecordExpired Error = "agent: the agent record has expired"
	// ErrStale reports a request created too long before or too far after the device's clock (AG-9).
	ErrStale Error = "agent: the request is too old or from the future"
	// ErrNotAllowed reports a handle, host or mode that the agent record does not allow (AG-9).
	ErrNotAllowed Error = "agent: the agent record does not allow this request"
	// ErrApprover reports a decision whose approver is not an active device authority of the account (AG-12).
	ErrApprover Error = "agent: the decision is not from an active device of the account"
	// ErrDenied reports a signed denial (AG-11).
	ErrDenied Error = "agent: the request was denied"
	// ErrShortValue reports a value shorter than MinProxyValue for a request in mode proxy (AG-9, AG-12, PX-12).
	ErrShortValue Error = "agent: the value is too short for symbolon-proxy"
	// ErrSSHKey reports a request whose SSH key does not fit the secret: a key for a secret that is no SSH certificate
	// of a broker, or none for one that is (AG-9, AG-20).
	ErrSSHKey Error = "agent: the request's SSH key does not fit the secret"
)

// Formats and limits (23 §3, §4).
const (
	// Version is the format version of requests and decisions.
	Version = 1
	// MaxPurpose bounds the purpose in bytes.
	MaxPurpose = 200
	// MaxValue bounds a released value in bytes (items.MaxFieldValue).
	MaxValue = items.MaxFieldValue
	// MaxHostBytes bounds the destinations of one request in bytes, so that the largest request fits RequestPayload.
	MaxHostBytes = 512
	// RequestPayload is the size of every signcrypted request payload: the request's CBOR padded (04 IT-2 format) to
	// exactly this size, so that the server learns nothing from the lengths of handle, host and purpose (OI-242).
	RequestPayload = 1 << 10
	// DecisionPayload is the size of every signcrypted decision payload: approvals and denials alike, whatever the
	// value's length and the allow rules (23 L5, OI-242). The largest value and the largest rule set
	// (items.MaxAgentRules rules of every method and a pattern of items.MaxAgentPath bytes, about 3 KiB) fit below.
	DecisionPayload = MaxValue + 4<<10
	// padMarker ends the data before the zero padding (04 IT-2).
	padMarker = 0x80
	// MinProxyValue is the shortest value released in mode proxy, in bytes (PX-12, OI-244): the proxy's redaction of
	// echoes (PX-8) is an oracle that tells the agent process whether a text it made the API reflect equals the value,
	// which is harmless only for values that cannot be guessed.
	MinProxyValue = 16
	// MaxAge and MaxAhead bound a request's created time against the device's clock in seconds (AG-9).
	MaxAge   = 600
	MaxAhead = 120

	// ModeProxy: the value goes to symbolon-proxy (PX-6); ModePlain: to the agent process (AG-15).
	ModeProxy = "proxy"
	ModePlain = "plain"
	// Approve and Deny are the decisions.
	Approve = "approve"
	Deny    = "deny"

	opRequest  = "agent-request"
	opDecision = "agent-decision"
)

// Request is an agent's request for one secret (AG-7).
type Request struct {
	V       uint64  `cbor:"v"`
	Account logs.ID `cbor:"account"`
	Agent   logs.ID `cbor:"agent"`
	Request logs.ID `cbor:"request"`
	Handle  string  `cbor:"handle"`
	// Hosts are the destinations the approval is for (AG-3), sorted; exactly one with an SSH key (AG-20).
	Hosts   []string `cbor:"hosts"`
	Mode    string   `cbor:"mode"`
	Window  uint64   `cbor:"window"`
	Purpose string   `cbor:"purpose,omitempty"`
	Created uint64   `cbor:"created"`
	// SSHKey is the wire encoding of a fresh Ed25519 public key the agent side generated for this request (AG-20);
	// present exactly for a secret that is an SSH certificate of a broker.
	SSHKey []byte `cbor:"ssh_key,omitempty"`
}

// Decision is the signed answer of a device (AG-11). Value and Window are present exactly for an approval, Allow
// (the secret's allow rules, AG-16) only in one.
type Decision struct {
	V        uint64            `cbor:"v"`
	Decision string            `cbor:"decision"`
	Value    []byte            `cbor:"value,omitempty"`
	Grant    []byte            `cbor:"grant,omitempty"`
	Window   uint64            `cbor:"window,omitempty"`
	Allow    []items.AgentRule `cbor:"allow,omitempty"`
	// TOTP marks an approval whose value is a one-time code of a TOTP secret (AG-25).
	TOTP bool `cbor:"totp,omitempty"`
	// HintKey is K_hint of the agent (AG-28): it encrypts the hints of its later requests.
	HintKey  crypto.Secret `cbor:"hint_key"`
	Approver logs.ID       `cbor:"approver"`
	At       uint64        `cbor:"at"`
}

// String returns crypto.Redacted: a decision may hold a value.
func (Decision) String() string { return crypto.Redacted }

// GoString returns crypto.Redacted.
func (Decision) GoString() string { return crypto.Redacted }

// requestCtx is ctx_req (02 §10 "agent-request").
type requestCtx struct {
	Op      string  `cbor:"op"`
	Account logs.ID `cbor:"account"`
	Agent   logs.ID `cbor:"agent"`
	Request logs.ID `cbor:"request"`
}

// decisionCtx is ctx_dec (02 §10 "agent-decision").
type decisionCtx struct {
	Op          string    `cbor:"op"`
	Account     logs.ID   `cbor:"account"`
	Agent       logs.ID   `cbor:"agent"`
	Request     logs.ID   `cbor:"request"`
	RequestHash logs.Hash `cbor:"request_hash"`
}

// must unwraps results that can only fail on programming errors (inputs this package prepared and bounded).
func must[T any](v T, err error) T {
	if err != nil {
		panic("agent: internal invariant violated")
	}
	return v
}

// Params are the agent's choices for a new request.
type Params struct {
	Account logs.ID // the owner account (the trust anchor's account)
	Agent   logs.ID // the agent's machine id
	Handle  string
	Hosts   []string
	Mode    string
	Window  uint64
	Purpose string
	SSHKey  []byte // an Ed25519 public key blob for an SSH certificate (AG-20); nil otherwise
}

// NewRequest builds a request with a fresh id and the agent's clock (AG-7). Parameters out of range are ErrInvalid.
func NewRequest(p Params, now uint64) (*Request, error) {
	r := &Request{V: Version, Account: p.Account, Agent: p.Agent, Request: logs.NewID(), Handle: p.Handle,
		Hosts: p.Hosts, Mode: p.Mode, Window: p.Window, Purpose: p.Purpose, Created: now, SSHKey: p.SSHKey}
	if !r.valid() {
		return nil, ErrInvalid
	}
	return r, nil
}

// valid checks the ranges of a request (AG-3, AG-7).
func (r *Request) valid() bool {
	if r.V != Version {
		return false
	}
	if !items.ValidAgentHandle(r.Handle) {
		return false
	}
	if !ValidHosts(r.Hosts) {
		return false
	}
	if !validMode(r.Mode) {
		return false
	}
	if r.Window == 0 {
		return false
	}
	if r.Window > items.MaxAgentWindow {
		return false
	}
	if !ValidPurpose(r.Purpose) {
		return false
	}
	if !validSSHKey(r.SSHKey) {
		return false
	}
	if r.SSHKey != nil {
		if len(r.Hosts) > 1 {
			return false
		}
	}
	return r.Created != 0
}

// ValidHosts reports whether hosts can be the destinations of one request: a valid list (items.ValidAgentHosts) of at
// most MaxHostBytes bytes in all.
func ValidHosts(hosts []string) bool {
	if !items.ValidAgentHosts(hosts) {
		return false
	}
	return len(strings.Join(hosts, "")) <= MaxHostBytes
}

// Destination returns the destinations as the human sees them (AG-10).
func (r *Request) Destination() string { return strings.Join(r.Hosts, ", ") }

// validSSHKey reports whether k is absent or the strictly parsed wire encoding of an Ed25519 public key (AG-20).
func validSSHKey(k []byte) bool {
	if k == nil {
		return true
	}
	typ, _ := crypto.SSHPublicKeyType(k) // "" for a blob that does not parse
	return typ == crypto.SSHTypeEd25519
}

// SSHFingerprint returns the SHA256 fingerprint of the request's SSH key (AG-10), "" without one.
func (r *Request) SSHFingerprint() string {
	fp, _ := crypto.SSHFingerprint(r.SSHKey) // a decoded or built request has a valid key or none ("")
	return fp
}

// validMode reports whether m is ModeProxy or ModePlain.
func validMode(m string) bool {
	if m == ModeProxy {
		return true
	}
	return m == ModePlain
}

// ValidPurpose reports whether s is a purpose: at most MaxPurpose bytes of NFC text without control or format
// characters (empty: none). Format characters (Unicode Cf: bidi overrides, zero-width joiners) are refused because
// they could make the text shown to the human differ from what it seems (AG-10).
func ValidPurpose(s string) bool {
	if len(s) > MaxPurpose {
		return false
	}
	if text.CheckNFC(s) != nil {
		return false
	}
	for _, c := range s {
		if control(c) {
			return false
		}
	}
	return true
}

// control reports whether c is a C0 or C1 control character, DEL or a format character (Cf).
func control(c rune) bool {
	if unicode.Is(unicode.Cf, c) {
		return true
	}
	if c < 0x20 {
		return true
	}
	if c < 0x7f {
		return false
	}
	return c < 0xa0
}

// Encode returns the canonical CBOR encoding of the request (padded, the signcrypted payload; unpadded, the input of
// request_hash).
func (r *Request) Encode() []byte { return must(cbor.Marshal(r)) }

// Hash returns request_hash = H(CBOR(request)) (23 §3).
func (r *Request) Hash() logs.Hash { return logs.Hash(crypto.Hash(r.Encode())) }

// requestCtxBytes returns ctx_req for the ids.
func requestCtxBytes(account, agent, request logs.ID) []byte {
	return must(cbor.Marshal(requestCtx{Op: opRequest, Account: account, Agent: agent, Request: request}))
}

// decisionCtxBytes returns ctx_dec for a request.
func decisionCtxBytes(r *Request) []byte {
	return must(cbor.Marshal(decisionCtx{Op: opDecision, Account: r.Account, Agent: r.Agent, Request: r.Request,
		RequestHash: r.Hash()}))
}

// Seal signcrypts the request from the agent's keys to the account identity of the current epoch (AG-7).
func (r *Request) Seal(agent *crypto.AuthorityKeys, identity *crypto.Bundle) []byte {
	return must(crypto.SCSeal(agent, identity, requestCtxBytes(r.Account, r.Agent, r.Request),
		pad(r.Encode(), RequestPayload)))
}

// OpenRequest opens a listed request envelope on a device (AG-9): with the device's identity keys of the current
// epoch, against the agent bundle (whose kid the caller checked with CheckBundle) and exactly ctx_req of the listed
// account, machine and request ids. The payload must decode strictly, name the same ids and be in range. Signcryption
// failures are passed through (crypto.ErrWrongSender, ErrWrongContext, ErrAuth, ErrSignature, …).
func OpenRequest(identity *crypto.AuthorityKeys, agent *crypto.Bundle, account, machine, request logs.ID,
	env []byte) (*Request, error) {
	raw, err := crypto.SCOpen(identity, agent, requestCtxBytes(account, machine, request), env)
	if err != nil {
		return nil, err
	}
	r, err := decodeRequest(raw)
	if err != nil {
		return nil, err
	}
	if r.Account != account {
		return nil, ErrMalformed
	}
	if r.Agent != machine {
		return nil, ErrMalformed
	}
	if r.Request != request {
		return nil, ErrMalformed
	}
	return r, nil
}

// decodeRequest decodes a request payload strictly: exactly RequestPayload bytes of padding format, canonical CBOR
// without unknown keys, the ranges of AG-7.
func decodeRequest(raw []byte) (*Request, error) {
	b, err := unpad(raw, RequestPayload)
	if err != nil {
		return nil, err
	}
	var r Request
	if err := cbor.Unmarshal(b, &r); err != nil {
		return nil, ErrMalformed
	}
	if !r.valid() {
		return nil, ErrMalformed
	}
	return &r, nil
}

// CheckBundle checks that the agent bundle the server lists is the one the record pins (AG-9).
func CheckBundle(rec *items.AgentRecord, b *crypto.Bundle) error {
	k := b.Kid()
	if string(k[:]) != string(rec.Kid) {
		return ErrKid
	}
	return nil
}

// Check applies the record's rules to an opened request at the device's clock now (AG-9) and returns the secret
// the request names. The caller has found the record (AG-6) and checked the bundle (CheckBundle).
func Check(rec *items.AgentRecord, r *Request, now uint64) (items.AgentSecret, error) {
	if rec.Expired(now) {
		return items.AgentSecret{}, ErrRecordExpired
	}
	if !r.fresh(now) {
		return items.AgentSecret{}, ErrStale
	}
	s, _ := rec.Secret(r.Handle) // an unknown handle is the zero secret, which allows no host
	for _, h := range r.Hosts {
		if !s.AllowsHost(h) {
			return items.AgentSecret{}, ErrNotAllowed
		}
	}
	if r.Mode == ModePlain {
		if !s.Plain {
			return items.AgentSecret{}, ErrNotAllowed
		}
	}
	if !sshFits(s, r) {
		return items.AgentSecret{}, ErrSSHKey
	}
	if s.TOTP {
		if r.Mode != ModePlain {
			return items.AgentSecret{}, ErrTOTPMode // AG-23: a code is too short for symbolon-proxy (PX-12)
		}
	}
	return s, nil
}

// fresh reports whether the request was created at most MaxAge before and MaxAhead after the device's clock (AG-9).
func (r *Request) fresh(now uint64) bool {
	if r.Created > now+MaxAhead {
		return false
	}
	return r.Created+MaxAge >= now
}

// sshFits reports whether the request carries an SSH key exactly when the secret is an SSH certificate (AG-20).
func sshFits(s items.AgentSecret, r *Request) bool {
	if s.SSH() {
		return len(r.SSHKey) != 0
	}
	return len(r.SSHKey) == 0
}

// CheckValue checks the value a device would release for an opened request (AG-9, PX-12): in mode proxy it must be at
// least MinProxyValue bytes long, else ErrShortValue. Plain mode releases any value (the agent process gets it anyway,
// AG-15).
func CheckValue(r *Request, value []byte) error {
	if r.Mode != ModeProxy {
		return nil
	}
	if len(value) < MinProxyValue {
		return ErrShortValue
	}
	return nil
}

// Granted returns the window a device grants for a request under a secret: min(request window, secret window).
func Granted(r *Request, s items.AgentSecret) uint64 {
	return min(r.Window, s.MaxWindow())
}

// Decide builds and signcrypts a decision (AG-11) from the account identity of the current epoch to the agent
// bundle the record pins. For Approve, value is the released field value (1…MaxValue bytes), the window is
// Granted(r, s) and the allow rules are the secret's (AG-16); for Deny all three are absent. approver is the deciding device authority, now its clock.
func Decide(identity *crypto.AuthorityKeys, agent *crypto.Bundle, r *Request, s items.AgentSecret, approve bool,
	value []byte, approver logs.ID, now uint64) ([]byte, error) {
	d := Decision{V: Version, Decision: Deny, Approver: approver, At: now}
	if approve {
		if s.Broker != nil {
			return nil, ErrNotBroker // AG-17: DecideBroker
		}
		if s.TOTP {
			return nil, ErrNotBroker // AG-24: DecideTOTP
		}
		if len(value) == 0 {
			return nil, ErrInvalid
		}
		if len(value) > MaxValue {
			return nil, ErrInvalid
		}
		d.Decision, d.Value, d.Window, d.Allow = Approve, value, Granted(r, s), s.Allow
	}
	return d.seal(identity, agent, r), nil
}

// seal adds the agent's hint key (AG-28) and signcrypts the decision to the agent bundle.
func (d Decision) seal(identity *crypto.AuthorityKeys, agent *crypto.Bundle, r *Request) []byte {
	d.HintKey = HintKey(identity, r.Agent)
	return must(crypto.SCSeal(identity, agent, decisionCtxBytes(r), pad(must(cbor.Marshal(d)), DecisionPayload)))
}

// OpenDecision opens a decision for the agent's own pending request (AG-12): with the agent's keys, against the
// identity of the current epoch of the validated owner account log and exactly ctx_dec of r. The decision must
// decode strictly, come from an active device authority of the account, and an approval must carry a value (in mode
// proxy at least MinProxyValue bytes, ErrShortValue) and a window of at most the requested one. A valid denial is ErrDenied (with the decision).
func OpenDecision(agent *crypto.AuthorityKeys, owner *logs.AccountLog, r *Request, env []byte) (*Decision, error) {
	raw, err := crypto.SCOpen(agent, owner.Epoch().Identity, decisionCtxBytes(r), env)
	if err != nil {
		return nil, err
	}
	d, err := decodeDecision(raw)
	if err != nil {
		return nil, err
	}
	if err := d.check(r); err != nil {
		return nil, err
	}
	if err := CheckApprover(owner, d.Approver); err != nil {
		return nil, err
	}
	if d.Decision == Deny {
		return d, ErrDenied
	}
	return d, nil
}

// CheckApprover checks that the device that decided is an active device authority of the owner's account (AG-12), also
// again while a long window is open (PX-21): ErrApprover otherwise.
func CheckApprover(owner *logs.AccountLog, approver logs.ID) error {
	if !deviceOK(owner.Authority(approver)) {
		return ErrApprover
	}
	return nil
}

// decodeDecision decodes a decision payload strictly (exactly DecisionPayload bytes of padding format, canonical
// CBOR without unknown keys).
func decodeDecision(raw []byte) (*Decision, error) {
	b, err := unpad(raw, DecisionPayload)
	if err != nil {
		return nil, err
	}
	var d Decision
	if err := cbor.Unmarshal(b, &d); err != nil {
		return nil, ErrMalformed
	}
	return &d, nil
}

// check checks a decoded decision against the request it answers.
func (d *Decision) check(r *Request) error {
	if d.V != Version {
		return ErrMalformed
	}
	if len(d.HintKey) != crypto.KeySize {
		return ErrMalformed
	}
	switch d.Decision {
	case Approve:
		return d.approval(r)
	case Deny:
		return d.denial()
	}
	return ErrMalformed
}

// approval checks the value and window of an approval; in mode proxy the value must be at least MinProxyValue
// bytes long (PX-12).
func (d *Decision) approval(r *Request) error {
	if err := d.release(r); err != nil {
		return err
	}
	if d.Window == 0 {
		return ErrMalformed
	}
	if d.Window > r.Window {
		return ErrMalformed
	}
	if !items.ValidAgentRules(d.Allow) {
		return ErrMalformed
	}
	return nil
}

// release checks what an approval releases: either a value (in mode proxy at least MinProxyValue bytes, PX-12) or a
// grant for a broker (AG-17), never both. A request with an SSH key is answered by a grant only (AG-21); an approval
// with totp carries a code (AG-25).
func (d *Decision) release(r *Request) error {
	if d.TOTP {
		return d.code(r)
	}
	if len(d.Grant) != 0 {
		if len(d.Value) != 0 {
			return ErrMalformed
		}
		if len(d.Grant) > MaxGrant {
			return ErrMalformed
		}
		return nil
	}
	if r.SSHKey != nil {
		return ErrSSHKey
	}
	if len(d.Value) == 0 {
		return ErrMalformed
	}
	if len(d.Value) > MaxValue {
		return ErrMalformed
	}
	return CheckValue(r, d.Value)
}

// denial checks that a denial carries neither value nor grant nor window nor rules, and no totp.
func (d *Decision) denial() error {
	if d.TOTP {
		return ErrMalformed
	}
	if len(d.Value) != 0 {
		return ErrMalformed
	}
	if len(d.Grant) != 0 {
		return ErrMalformed
	}
	if d.Window != 0 {
		return ErrMalformed
	}
	if len(d.Allow) != 0 {
		return ErrMalformed
	}
	return nil
}

// deviceOK reports whether a looked-up authority (AccountLog.Authority) is an active device authority.
func deviceOK(a *logs.Authority, ok bool) bool {
	if !ok {
		return false
	}
	if a.Kind != logs.AuthorityDevice {
		return false
	}
	return !a.Removed
}

// pad returns x ‖ 0x80 ‖ 0x00… of exactly size bytes (the padding format of 04 IT-2). The callers' payloads are
// bounded below size: a request by its ranges (AG-7), a decision by MaxValue and the rule limits (AG-16).
func pad(x []byte, size int) []byte {
	out := make([]byte, size)
	copy(out, x)
	out[len(x)] = padMarker
	return out
}

// unpad reverses pad for a payload that must be exactly size bytes long: it strips the trailing zero bytes and the
// single 0x80 before them. Anything else is ErrMalformed.
func unpad(p []byte, size int) ([]byte, error) {
	if len(p) != size {
		return nil, ErrMalformed
	}
	t := bytes.TrimRight(p, "\x00")
	if len(t) == 0 {
		return nil, ErrMalformed
	}
	if t[len(t)-1] != padMarker {
		return nil, ErrMalformed
	}
	return t[:len(t)-1], nil
}
