package sync

import (
	"cmp"
	"context"
	"errors"
	"slices"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/agent"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

// AI agents (spec/23): the device side of approval per use. The device lists the requests the server relays, finds
// the agent record among the items of the vaults it read (AG-6), checks each request against it (AG-9) and decides
// one request at a time with a signed decision for the pinned agent bundle (AG-11). The formats and checks are in
// core/agent; this file adds the transport and the vault reads.

// AgentTransport is the account side of the server's AgentService (23 §3.1) and the machine listing. Everything it
// returns is untrusted; the engine checks it with core/agent against the agent record and the own identity.
type AgentTransport interface {
	// ListAgentRequests returns the open requests of the own account.
	ListAgentRequests(ctx context.Context) ([]AgentListing, error)
	// PutAgentDecision stores the decision of an open request, once.
	PutAgentDecision(ctx context.Context, request ID, envelope []byte) error
	// AgentBundle returns the bundle the server lists for an active machine of the own account.
	AgentBundle(ctx context.Context, machine ID) (*crypto.Bundle, error)
}

// AgentListing is an open request as the server lists it: the request id, the machine that stored it and the
// server's time (hints), and the envelope.
type AgentListing struct {
	ID       ID
	Machine  ID
	Envelope []byte
	Created  uint64
}

// AgentRequestView is a listed request as this device checked it (AG-9): the opened request (nil when Err is
// set), the agent record that allows it, the secret it names, the title of the secret's item and the window a
// decision grants (for a TOTP secret at most: the decision also ends it with the code's period, AG-24). Only a view
// without Err may be shown for a decision (AG-10). Refused is the opened request of a view whose Err is
// agent.ErrNotAllowed: the agent sealed it, its record does not allow it. It is for display only (AG-31).
type AgentRequestView struct {
	Server  AgentListing
	Request *agent.Request
	Err     error
	Refused *agent.Request
	Agent   agent.Found
	Secret  items.AgentSecret
	Title   string
	Granted uint64

	bundle *crypto.Bundle
	value  []byte
	broker *crypto.Bundle // the pinned broker bundle of a secret with a broker (AG-17)
	totp   *items.TOTP    // the TOTP configuration of a secret with totp (AG-23); the code is computed at the decision
}

// String returns crypto.Redacted: a checked view holds the value a decision would release.
func (AgentRequestView) String() string { return crypto.Redacted }

// GoString returns crypto.Redacted.
func (AgentRequestView) GoString() string { return crypto.Redacted }

// AgentRequests lists the open agent requests of the own account and checks each against the agent records in the
// given vaults (the vaults the device synced in this operation) and the device's identity (AG-6, AG-9). A request
// that fails a check is returned with Err and must not be offered for approval; so is a request this holder decided
// already (ErrAgentDecided, 07 CS-20).
func (e *Engine) AgentRequests(ctx context.Context, at AgentTransport, d *account.Device, vaults []ID) (
	[]AgentRequestView, error) {
	list, err := at.ListAgentRequests(ctx)
	if err != nil {
		return nil, err
	}
	cands, err := e.AgentCandidates(vaults)
	if err != nil {
		return nil, err
	}
	out := make([]AgentRequestView, 0, len(list))
	for _, l := range list {
		v := AgentRequestView{Server: l}
		if e.agentDecided(l.ID) {
			v.Err = ErrAgentDecided
		} else {
			v.Err = e.checkAgent(ctx, at, d, cands, &v)
		}
		out = append(out, v)
	}
	return out, nil
}

// AgentCandidates reads every accepted item of the vaults with its author account; plaintexts outside the schema
// are left out.
func (e *Engine) AgentCandidates(vaults []ID) ([]agent.Candidate, error) {
	var out []agent.Candidate
	for _, v := range vaults {
		for _, t := range e.vault(v).state.Triples() {
			rev, err := e.Open(v, ID(t.Item))
			if err != nil {
				return nil, err
			}
			p, _ := rev.Plain() // nil outside the schema (IT-13): never a record
			out = append(out, agent.Candidate{Vault: v, Item: ID(t.Item), Author: ID(rev.Header.Author.Account),
				Plain: p})
		}
	}
	return out, nil
}

// AgentHints returns the table with which this device opens the hints of push pings while it is locked (23 AG-30),
// from the agent records in the given vaults.
func (e *Engine) AgentHints(ctx context.Context, d *account.Device, vaults []ID) (*agent.HintTable, error) {
	own, err := e.CurrentIdentity(ctx, d)
	if err != nil {
		return nil, err
	}
	cands, err := e.AgentCandidates(vaults)
	if err != nil {
		return nil, err
	}
	return agent.NewHintTable(own, e.ownAccount(), cands), nil
}

// checkAgent runs AG-9 for one listed request and fills the view.
func (e *Engine) checkAgent(ctx context.Context, at AgentTransport, d *account.Device, cands []agent.Candidate,
	v *AgentRequestView) error {
	l := v.Server
	f, err := agent.FindRecord(cands, e.ownAccount(), l.Machine)
	if err != nil {
		return err
	}
	v.Agent = f
	b, err := at.AgentBundle(ctx, l.Machine)
	if err != nil {
		return err
	}
	if err := agent.CheckBundle(f.Record, b); err != nil {
		return err
	}
	own, err := e.CurrentIdentity(ctx, d)
	if err != nil {
		return err
	}
	r, err := agent.OpenRequest(own, b, e.ownAccount(), l.Machine, l.ID, l.Envelope)
	if err != nil {
		return err
	}
	s, err := agent.Check(f.Record, r, e.now())
	if errors.Is(err, agent.ErrNotAllowed) {
		v.Refused = r
	}
	if err != nil {
		return err
	}
	if s.Broker != nil {
		return e.checkBroker(ctx, at, r, s, b, v)
	}
	p, err := e.secretItem(f.Vault, s)
	if err != nil {
		return err
	}
	if s.TOTP {
		t, err := agent.TOTPOf(p)
		if err != nil {
			return err
		}
		v.Request, v.Secret, v.Title, v.Granted, v.bundle, v.totp = r, s, p.Title, agent.Granted(r, s), b, t
		return nil
	}
	value, err := agent.Value(p, s.Field)
	if err != nil {
		return err
	}
	if err := agent.CheckValue(r, value); err != nil {
		return err // PX-12: the proxy cannot protect a value that can be guessed
	}
	v.Request, v.Secret, v.Title, v.Granted, v.bundle, v.value = r, s, p.Title, agent.Granted(r, s), b, value
	return nil
}

// secretItem returns the plaintext of a secret's item in the record's vault: nil for a missing item or one outside
// the schema, which agent.Value and agent.TOTPOf refuse (agent.ErrSecretItem). An item whose current revision another
// account wrote is agent.ErrSecretAuthor (AG-9: the title shown and the value released are the owner's, as the
// record).
func (e *Engine) secretItem(vault ID, s items.AgentSecret) (*items.Plain, error) {
	rev, err := e.Open(vault, ID(s.Item))
	if err != nil {
		return nil, nil
	}
	if ID(rev.Header.Author.Account) != e.ownAccount() {
		return nil, agent.ErrSecretAuthor
	}
	p, _ := rev.Plain()
	return p, nil
}

// checkBroker fills the view of a request for a secret with a broker (AG-17): the broker bundle the server lists must
// be the one the record pins. There is no item; the title is the broker role.
func (e *Engine) checkBroker(ctx context.Context, at AgentTransport, r *agent.Request, s items.AgentSecret,
	b *crypto.Bundle, v *AgentRequestView) error {
	bb, err := at.AgentBundle(ctx, ID(s.Broker.Machine))
	if err != nil {
		return err
	}
	if err := agent.CheckBroker(s, bb); err != nil {
		return err
	}
	v.Request, v.Secret, v.Title, v.Granted, v.bundle, v.broker = r, s, s.Broker.Role, agent.Granted(r, s), b, bb
	return nil
}

// ErrAgentChanged reports that the server lists another request under the id than the one the human was shown
// (AG-10): an agent identity can seal several requests under one id, and the server chooses which one it lists.
const ErrAgentChanged Error = "sync: the agent request is not the one shown"

// DecideAgent approves or denies one open agent request after the caller showed its view (AG-10, AG-11): it lists
// and checks the requests again, requires the re-opened request to be exactly the one shown (shown is its
// Request.Hash(), which binds the account, the agent's machine id, the request id and every parameter), signcrypts
// the decision from the device's identity to the pinned agent bundle (an approval with the secret's value and the
// granted window) and stores it. A request the server does not list is ErrNotFound, another request under the same
// id ErrAgentChanged; one that fails a check returns its error and is not decided. The view is returned for the
// caller's report.
func (e *Engine) DecideAgent(ctx context.Context, at AgentTransport, d *account.Device, vaults []ID, id ID,
	shown logs.Hash, approve bool) (AgentRequestView, error) {
	views, err := e.AgentRequests(ctx, at, d, vaults)
	if err != nil {
		return AgentRequestView{}, err
	}
	v, err := findAgent(views, id)
	if err != nil {
		return v, err
	}
	if v.Err != nil {
		return v, v.Err
	}
	if v.Request.Hash() != shown {
		return v, ErrAgentChanged
	}
	env := v.decide(d, approve, e.now())
	return v, e.run(ctx, func(w *ClientState) error {
		if err := at.PutAgentDecision(ctx, id, env); err != nil {
			return err
		}
		w.Agents = decided(w.Agents, AgentDecided{Request: id, Until: v.Request.Created + agent.MaxAge}, e.now())
		return nil
	})
}

// decide signcrypts the decision of a checked view: a denial, an approval with the value, for a secret with a broker
// an approval with a grant, for a TOTP secret one with the code at now (AG-11, AG-17, AG-24). The view passed
// checkAgent, which loaded the identity, so none of the calls can fail: the value passed agent.Value (non-empty, at most an item field's
// agent.MaxValue bytes), the broker bundle agent.CheckBroker, the TOTP configuration agent.TOTPOf and the request's
// mode agent.Check.
func (v *AgentRequestView) decide(d *account.Device, approve bool, now uint64) []byte {
	if !approve {
		return must(agent.Decide(d.Identity(), v.bundle, v.Request, v.Secret, false, nil, d.Authority(), now))
	}
	if v.broker != nil {
		return must(agent.DecideBroker(d.Identity(), v.bundle, v.broker, v.Request, v.Secret, d.Authority(), now))
	}
	if v.totp != nil {
		return must(agent.DecideTOTP(d.Identity(), v.bundle, v.Request, v.Secret, v.totp, d.Authority(), now))
	}
	return must(agent.Decide(d.Identity(), v.bundle, v.Request, v.Secret, true, v.value, d.Authority(), now))
}

// ErrAgentDecided reports a listed agent request whose id this holder decided already (07 CS-20, OI-240): a server
// that lists it again gets no second dialog.
const ErrAgentDecided Error = "sync: this device decided the agent request already"

// MaxAgentDecided bounds the decided agent requests a client state keeps (07 CS-20).
const MaxAgentDecided = 256

// AgentDecided is an agent request this holder decided (07 §2 agents, CS-20): its id and the last second of the
// holder's clock at which AG-9 would still accept it (created + agent.MaxAge).
type AgentDecided struct {
	Request ID     `cbor:"request"`
	Until   uint64 `cbor:"until"`
}

func agentDecidedKey(a AgentDecided) []byte { return a.Request[:] }

// agentDecided reports whether this holder decided the request id and AG-9 could still accept it.
func (e *Engine) agentDecided(id ID) bool {
	i, found := slices.BinarySearchFunc(e.st.Agents, id, func(a AgentDecided, x ID) int { return compareIDs(a.Request, x) })
	if !found {
		return false
	}
	return e.st.Agents[i].Until >= e.now()
}

// decided returns list with a, sorted by request id, without the entries that AG-9 refuses as stale anyway (Until
// before now) and with at most MaxAgentDecided entries: the ones that run out first are dropped.
func decided(list []AgentDecided, a AgentDecided, now uint64) []AgentDecided {
	out := []AgentDecided{a}
	for _, x := range list {
		if x.Until < now {
			continue
		}
		if x.Request == a.Request {
			continue
		}
		out = append(out, x)
	}
	slices.SortStableFunc(out[1:], func(x, y AgentDecided) int { return cmp.Compare(y.Until, x.Until) })
	out = out[:min(len(out), MaxAgentDecided)]
	slices.SortFunc(out, func(x, y AgentDecided) int { return compareIDs(x.Request, y.Request) })
	return out
}

// findAgent returns the view of a listed request.
func findAgent(vs []AgentRequestView, id ID) (AgentRequestView, error) {
	for _, v := range vs {
		if v.Server.ID == id {
			return v, nil
		}
	}
	return AgentRequestView{}, ErrNotFound
}
