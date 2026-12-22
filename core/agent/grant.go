package agent

import (
	"fmt"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

// Broker tokens (23 AG-17…AG-19, 22 BR-38…BR-44). For a secret with a broker, the approving device does not release
// a value: it signcrypts a grant from the account identity to the broker's machine bundle that the record pins and
// puts it into the decision. The agent side hands the grant to the broker, which mints a short-lived token at the
// role's service and signcrypts it from its machine keys to the agent bundle that the grant names. Neither the
// server nor whoever relays the grant can read it, widen it or redirect the token.

const (
	// ErrGrant reports a grant or token that fails its checks (AG-18, AG-19).
	ErrGrant Error = "agent: invalid broker grant or token"
	// ErrBroker reports a broker bundle whose kid is not the one the agent record pins (AG-17).
	ErrBroker Error = "agent: the broker's key is not the one compared at registration"
	// ErrNotBroker reports a broker operation on a secret without a broker, or a value release for one with a broker.
	ErrNotBroker Error = "agent: the secret's kind does not fit the operation"
)

const (
	// GrantPayload is the size of every signcrypted grant payload: the agent bundle (about 3.2 KiB), the largest
	// rule set (about 3 KiB) and the ids fit below.
	GrantPayload = 8 << 10
	// MaxToken bounds a minted token in bytes.
	MaxToken = 8 << 10
	// TokenPayload is the size of every signcrypted token payload.
	TokenPayload = MaxToken + 1<<10
	// MaxGrant bounds a grant envelope inside a decision.
	MaxGrant = GrantPayload + crypto.MaxSCContext + 8<<10

	opGrant = "agent-grant"
	opToken = "agent-token"
)

// Grant is what a device grants a broker for one approved request (AG-18): the ids, the agent bundle the token is
// for, the broker role, the request's handle, destination and mode, the allow rules of the secret, the approving
// device, the device's clock and the end of the window.
type Grant struct {
	V        uint64            `cbor:"v"`
	Account  logs.ID           `cbor:"account"`
	Agent    logs.ID           `cbor:"agent"`
	Request  logs.ID           `cbor:"request"`
	Broker   logs.ID           `cbor:"broker"`
	Bundle   []byte            `cbor:"bundle"`
	Role     string            `cbor:"role"`
	Handle   string            `cbor:"handle"`
	Host     string            `cbor:"host"`
	Mode     string            `cbor:"mode"`
	Allow    []items.AgentRule `cbor:"allow,omitempty"`
	Approver logs.ID           `cbor:"approver"`
	At       uint64            `cbor:"at"`
	Until    uint64            `cbor:"until"`
	// SSHKey is the request's SSH key (AG-20): the broker certifies exactly this key.
	SSHKey []byte `cbor:"ssh_key,omitempty"`
}

// Token is a minted token for the agent (AG-19): the value and its end (Unix seconds).
type Token struct {
	V       uint64 `cbor:"v"`
	Value   []byte `cbor:"value"`
	Expires uint64 `cbor:"expires"`
}

// String returns crypto.Redacted: a token holds a credential.
func (Token) String() string { return crypto.Redacted }

// GoString returns crypto.Redacted.
func (Token) GoString() string { return crypto.Redacted }

// brokerCtx is ctx_grant and ctx_token: {op, account, agent, request, broker}.
type brokerCtx struct {
	Op      string  `cbor:"op"`
	Account logs.ID `cbor:"account"`
	Agent   logs.ID `cbor:"agent"`
	Request logs.ID `cbor:"request"`
	Broker  logs.ID `cbor:"broker"`
}

// brokerCtxBytes returns the context of a grant or a token.
func brokerCtxBytes(op string, account, agent, request, broker logs.ID) []byte {
	return must(cbor.Marshal(brokerCtx{Op: op, Account: account, Agent: agent, Request: request, Broker: broker}))
}

// CheckBroker checks that the broker bundle the server lists is the one the secret pins (AG-17).
func CheckBroker(s items.AgentSecret, b *crypto.Bundle) error {
	if s.Broker == nil {
		return ErrNotBroker
	}
	k := b.Kid()
	if string(k[:]) != string(s.Broker.Kid) {
		return ErrBroker
	}
	return nil
}

// DecideBroker builds the approval of a request for a secret with a broker (AG-17, AG-18): a grant signcrypted from
// the account identity of the current epoch to the broker bundle (checked with CheckBroker) inside a decision
// signcrypted to the agent bundle. The window is Granted(r, s), the rules are the secret's.
func DecideBroker(identity *crypto.AuthorityKeys, agentBundle, broker *crypto.Bundle, r *Request,
	s items.AgentSecret, approver logs.ID, now uint64) ([]byte, error) {
	if err := CheckBroker(s, broker); err != nil {
		return nil, err
	}
	w := Granted(r, s)
	g := Grant{V: Version, Account: r.Account, Agent: r.Agent, Request: r.Request, Broker: logs.ID(s.Broker.Machine),
		Bundle: agentBundle.Bytes(), Role: s.Broker.Role, Handle: r.Handle, Host: r.Host, Mode: r.Mode, Allow: s.Allow,
		Approver: approver, At: now, Until: now + w, SSHKey: r.SSHKey}
	ctx := brokerCtxBytes(opGrant, g.Account, g.Agent, g.Request, g.Broker)
	genv := must(crypto.SCSeal(identity, broker, ctx, pad(must(cbor.Marshal(g)), GrantPayload)))
	d := Decision{V: Version, Decision: Approve, Grant: genv, Window: w, Allow: s.Allow, Approver: approver, At: now}
	return must(crypto.SCSeal(identity, agentBundle, decisionCtxBytes(r), pad(must(cbor.Marshal(d)), DecisionPayload))), nil
}

// BrokerOf returns the broker's machine id and kid that an approval's grant is addressed to (AG-19). The grant's
// header is authenticated by the decision that carries it; it must name the account identity of the current epoch
// as sender and exactly ctx_grant of the request.
func BrokerOf(owner *logs.AccountLog, r *Request, d *Decision) (logs.ID, crypto.Kid, error) {
	sender, recipient, ctx, err := crypto.EnvelopeHeader(d.Grant)
	if err != nil {
		return logs.ID{}, crypto.Kid{}, fmt.Errorf("%w: header", ErrGrant)
	}
	if sender != owner.Epoch().Identity.Kid() {
		return logs.ID{}, crypto.Kid{}, fmt.Errorf("%w: sender", ErrGrant)
	}
	var c brokerCtx
	if err := cbor.Unmarshal(ctx, &c); err != nil {
		return logs.ID{}, crypto.Kid{}, fmt.Errorf("%w: ctx encoding", ErrGrant)
	}
	if string(ctx) != string(brokerCtxBytes(opGrant, r.Account, r.Agent, r.Request, c.Broker)) {
		return logs.ID{}, crypto.Kid{}, fmt.Errorf("%w: ctx", ErrGrant)
	}
	return c.Broker, recipient, nil
}

// OpenGrant opens a grant on the broker (BR-40): with the broker's machine keys, against the identity of the current
// epoch of the validated owner account log and exactly ctx_grant of the ids the request names, at the broker's clock
// now. The grant must decode strictly, name the same ids and a valid agent bundle, come from an active device
// authority of the account, and be inside its window (At ≤ now + MaxAhead, now < Until ≤ At + MaxAgentWindow). It
// returns the grant and the agent bundle.
func OpenGrant(broker *crypto.AuthorityKeys, brokerID logs.ID, owner *logs.AccountLog, agentID, request logs.ID,
	env []byte, now uint64) (*Grant, *crypto.Bundle, error) {
	account := owner.Account()
	raw, err := crypto.SCOpen(broker, owner.Epoch().Identity, brokerCtxBytes(opGrant, account, agentID, request,
		brokerID), env)
	if err != nil {
		return nil, nil, err
	}
	b, err := unpad(raw, GrantPayload)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: padding", err)
	}
	var g Grant
	if err := cbor.Unmarshal(b, &g); err != nil {
		return nil, nil, fmt.Errorf("%w: encoding", ErrMalformed)
	}
	if err := g.ids(account, agentID, request, brokerID); err != nil {
		return nil, nil, err
	}
	if err := g.valid(now); err != nil {
		return nil, nil, err
	}
	if !deviceOK(owner.Authority(g.Approver)) {
		return nil, nil, ErrApprover
	}
	ab, err := crypto.ParseBundle(g.Bundle)
	if err != nil {
		return nil, nil, ErrMalformed
	}
	return &g, ab, nil
}

// ids checks that a grant names the expected ids.
func (g *Grant) ids(account, agentID, request, brokerID logs.ID) error {
	if g.Account != account {
		return ErrMalformed
	}
	if g.Agent != agentID {
		return ErrMalformed
	}
	if g.Request != request {
		return ErrMalformed
	}
	if g.Broker != brokerID {
		return ErrMalformed
	}
	return nil
}

// valid checks the version, ranges and window of a grant at the broker's clock now.
func (g *Grant) valid(now uint64) error {
	if g.V != Version {
		return ErrMalformed
	}
	r := Request{V: Version, Handle: g.Handle, Host: g.Host, Mode: g.Mode, Window: 1, Created: 1, SSHKey: g.SSHKey}
	if !r.valid() {
		return ErrMalformed
	}
	if !items.ValidBrokerRole(g.Role) {
		return ErrMalformed
	}
	if !items.ValidAgentRules(g.Allow) {
		return ErrMalformed
	}
	if g.Until <= g.At {
		return fmt.Errorf("%w: empty window", ErrMalformed)
	}
	if g.Until-g.At > items.MaxAgentWindow {
		return fmt.Errorf("%w: window too long", ErrMalformed)
	}
	if g.At > now+MaxAhead {
		return ErrStale
	}
	if now >= g.Until {
		return ErrStale
	}
	return nil
}

// SealToken signcrypts a minted token from the broker's machine keys to the agent bundle of the grant (BR-42).
// value is 1…MaxToken bytes.
func SealToken(broker *crypto.AuthorityKeys, agentBundle *crypto.Bundle, g *Grant, value []byte,
	expires uint64) ([]byte, error) {
	if len(value) == 0 {
		return nil, ErrInvalid
	}
	if len(value) > MaxToken {
		return nil, ErrInvalid
	}
	t := Token{V: Version, Value: value, Expires: expires}
	ctx := brokerCtxBytes(opToken, g.Account, g.Agent, g.Request, g.Broker)
	return must(crypto.SCSeal(broker, agentBundle, ctx, pad(must(cbor.Marshal(t)), TokenPayload))), nil
}

// OpenToken opens a token on the agent side (AG-19): with the agent's keys, against the broker bundle whose kid
// BrokerOf returned, exactly ctx_token of the request and broker. The token must decode strictly and carry a value
// of 1…MaxToken bytes (in mode proxy at least MinProxyValue, ErrShortValue) and an end after the decision's time.
func OpenToken(agentKeys *crypto.AuthorityKeys, broker *crypto.Bundle, brokerID logs.ID, r *Request, d *Decision,
	env []byte) (*Token, error) {
	raw, err := crypto.SCOpen(agentKeys, broker, brokerCtxBytes(opToken, r.Account, r.Agent, r.Request, brokerID), env)
	if err != nil {
		return nil, err
	}
	b, err := unpad(raw, TokenPayload)
	if err != nil {
		return nil, fmt.Errorf("%w: padding", err)
	}
	var t Token
	if err := cbor.Unmarshal(b, &t); err != nil {
		return nil, fmt.Errorf("%w: encoding", ErrMalformed)
	}
	if err := t.check(r, d); err != nil {
		return nil, err
	}
	return &t, nil
}

// check checks a decoded token against the request and decision it answers.
func (t *Token) check(r *Request, d *Decision) error {
	if t.V != Version {
		return ErrMalformed
	}
	if len(t.Value) == 0 {
		return ErrMalformed
	}
	if len(t.Value) > MaxToken {
		return ErrMalformed
	}
	if t.Expires <= d.At {
		return ErrGrant
	}
	if len(r.SSHKey) != 0 {
		_, _, err := OpenSSHToken(r, t.Value) // AG-21; an SSH token is never a guessable value (PX-12)
		return err
	}
	return CheckValue(r, t.Value)
}

// The redemption at the broker (22 BR-39): the agent side posts a Redemption as canonical CBOR to RedeemPath and
// receives a Redeemed. Both are only carriers: the grant and the token are signcrypted, the broker bundle is checked
// against the kid BrokerOf returns.
const (
	// RedeemPath is the broker's endpoint for grants.
	RedeemPath = "/v1/agent"
	// RedeemType is the media type of both bodies.
	RedeemType = "application/cbor"
	// RedeemRestarted is the error code of a 401 for a grant from before the broker's restart fence (22 BR-41): the
	// approval is lost, a new one works.
	RedeemRestarted = "restarted"
	// MaxRedeem bounds both bodies before they are decoded.
	MaxRedeem = 64 << 10
)

// Redemption is the body the agent side posts: its machine id, the request id and the grant envelope.
type Redemption struct {
	V       uint64  `cbor:"v"`
	Agent   logs.ID `cbor:"agent"`
	Request logs.ID `cbor:"request"`
	Grant   []byte  `cbor:"grant"`
}

// Redeemed is the broker's answer: its machine bundle and the token envelope.
type Redeemed struct {
	V      uint64 `cbor:"v"`
	Bundle []byte `cbor:"bundle"`
	Token  []byte `cbor:"token"`
}

// DecodeRedemption decodes a posted body strictly (BR-39).
func DecodeRedemption(b []byte) (*Redemption, error) {
	if len(b) > MaxRedeem {
		return nil, fmt.Errorf("%w: too large", ErrMalformed)
	}
	var r Redemption
	if err := cbor.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("%w: encoding", ErrMalformed)
	}
	if r.V != Version {
		return nil, ErrMalformed
	}
	if len(r.Grant) == 0 {
		return nil, ErrMalformed
	}
	if len(r.Grant) > MaxGrant {
		return nil, ErrMalformed
	}
	return &r, nil
}

// DecodeRedeemed decodes the broker's answer strictly (AG-19).
func DecodeRedeemed(b []byte) (*Redeemed, error) {
	if len(b) > MaxRedeem {
		return nil, fmt.Errorf("%w: too large", ErrMalformed)
	}
	var r Redeemed
	if err := cbor.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("%w: encoding", ErrMalformed)
	}
	if r.V != Version {
		return nil, ErrMalformed
	}
	return &r, nil
}

// Encode returns the canonical CBOR encoding of a redemption.
func (r *Redemption) Encode() []byte { return must(cbor.Marshal(r)) }

// Encode returns the canonical CBOR encoding of an answer.
func (r *Redeemed) Encode() []byte { return must(cbor.Marshal(r)) }
