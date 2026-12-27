// Package agentclient is the agent side of approval per use (spec/23 AG-7, AG-12), shared by `symbolon agent
// request` and symbolon-proxy: it syncs the owner's account log through the machine's pinned trust anchor, builds
// and signcrypts a request, stores it, polls for the decision and checks the decision against its own pending
// request. Formats and checks are in core/agent.
package agentclient

import (
	"context"
	"errors"
	stdsync "sync"
	"time"

	"github.com/WayneNani/symbolon/core/agent"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
)

// ErrTimeout reports that no decision arrived before the timeout (the request stays at the server until it expires).
var ErrTimeout = errors.New("agentclient: no decision before the timeout")

// MaxTimeout is the longest wait for a decision: the server keeps a request for 10 minutes (23 AG-8); one minute
// less leaves room for the difference between the agent's and the server's clock.
const MaxTimeout = 9 * time.Minute

// DefaultPoll is the interval between two polls for the decision (23 AG-12).
const DefaultPoll = 2 * time.Second

// Transport is a machine session with the agent calls of AgentService (*client.MachineSession).
type Transport interface {
	sync.Transport
	// CreateAgentRequest stores a request envelope under its id, with its hint for the devices' notification (23
	// AG-29), nil without one.
	CreateAgentRequest(ctx context.Context, request logs.ID, envelope, hint []byte) error
	// GetAgentDecision returns the decision envelope once a device stored it.
	GetAgentDecision(ctx context.Context, request logs.ID) (bool, []byte, error)
}

// Asker asks for decisions in the name of one agent identity. It is safe for concurrent use: the machine (not safe
// for concurrent use) is used under a lock, the waits run in parallel.
type Asker struct {
	mu      stdsync.Mutex
	machine *machine.Machine
	now     func() time.Time
	sleep   func(context.Context, time.Duration) error
	poll    time.Duration
	broker  Redeemer
}

// New returns an Asker for a machine. now and sleep are the clock and the wait between polls (nil: the system clock
// and a timer); poll 0 means DefaultPoll.
func New(m *machine.Machine, now func() time.Time, sleep func(context.Context, time.Duration) error,
	poll time.Duration) *Asker {
	if now == nil {
		now = time.Now
	}
	if sleep == nil {
		sleep = wait
	}
	if poll == 0 {
		poll = DefaultPoll
	}
	return &Asker{machine: m, now: now, sleep: sleep, poll: poll}
}

// WithBroker sets the broker that redeems grants (AG-19) and returns the Asker. Without one an approval with a grant
// is ErrNoBroker.
func (a *Asker) WithBroker(r Redeemer) *Asker {
	a.broker = r
	return a
}

// wait sleeps for d or until ctx ends.
func wait(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// owner syncs the owner's account log under the lock and returns it with the agent's hint key (23 AG-28), nil before
// the first decision.
func (a *Asker) owner(ctx context.Context, t Transport) (*logs.AccountLog, crypto.Secret, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	l, err := a.machine.Owner(ctx, t)
	return l, a.machine.HintKey(), err
}

// keepHint keeps the hint key of a decision for the next requests. A directory that takes no writes keeps none: its
// requests have no hint, which only makes the devices' notification say less.
func (a *Asker) keepHint(ctx context.Context, k crypto.Secret) {
	a.mu.Lock()
	defer a.mu.Unlock()
	_ = a.machine.SetHintKey(ctx, k)
}

// Ask sends a request with the parameters (Account and Agent are filled in) and waits up to timeout (at most
// MaxTimeout) for the decision. It returns the request and an approval; a signed denial is agent.ErrDenied (with
// the decision), no decision in time ErrTimeout, and a decision that fails AG-12 the check's error. created, if not nil, is called
// once the server stored the request, before the wait: the agent side shows the request's confirmation code there
// (23 AG-27, PX-19).
func (a *Asker) Ask(ctx context.Context, t Transport, p agent.Params, timeout time.Duration,
	created func(*agent.Request)) (*agent.Request, *agent.Decision, error) {
	owner, hint, err := a.owner(ctx, t)
	if err != nil {
		return nil, nil, err
	}
	id := a.machine.Identity()
	p.Account, p.Agent = owner.Account(), id.ID()
	start := a.now()
	r, err := agent.NewRequest(p, unix(start))
	if err != nil {
		return nil, nil, err
	}
	env := r.Seal(id.Keys(), owner.Epoch().Identity)
	if err := t.CreateAgentRequest(ctx, r.Request, env, r.SealHint(hint)); err != nil {
		return r, nil, err
	}
	if created != nil {
		created(r)
	}
	deadline := start.Add(min(timeout, MaxTimeout))
	for {
		ready, env, err := t.GetAgentDecision(ctx, r.Request)
		if err != nil {
			return r, nil, err
		}
		if ready {
			return a.open(ctx, t, r, env)
		}
		if !a.now().Before(deadline) {
			return r, nil, ErrTimeout
		}
		if err := a.sleep(ctx, a.poll); err != nil {
			return r, nil, err
		}
	}
}

// open checks a decision against the pending request with a freshly synced owner log (AG-12, AG-14) and redeems the
// grant of an approval for a broker token (AG-19).
func (a *Asker) open(ctx context.Context, t Transport, r *agent.Request, env []byte) (*agent.Request,
	*agent.Decision, error) {
	owner, _, err := a.owner(ctx, t)
	if err != nil {
		return r, nil, err
	}
	d, err := agent.OpenDecision(a.machine.Identity().Keys(), owner, r, env)
	if d != nil {
		a.keepHint(ctx, d.HintKey)
	}
	if err != nil {
		return r, d, err
	}
	if len(d.Grant) == 0 {
		return r, d, nil
	}
	d, err = a.redeem(ctx, owner, r, d)
	return r, d, err
}

// Confirm checks with the server that an approval still stands (23 PX-21): the machine session is still accepted (a
// revoked agent's is not) and the approving device is still an active device of the owner's account, by a freshly synced
// log. machine.ErrUnreachable means that the server did not answer; every other error ends the approval.
func (a *Asker) Confirm(ctx context.Context, t Transport, approver logs.ID) error {
	owner, _, err := a.owner(ctx, t)
	if err != nil {
		return err
	}
	return agent.CheckApprover(owner, approver)
}

// unix returns t in Unix seconds (clocks before 1970 are 0).
func unix(t time.Time) uint64 {
	return uint64(max(t.Unix(), 0))
}
