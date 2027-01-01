package memserver

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Ahead is a transport that sends the requests of a plan together (sync.AheadTransport, spec/04 SY-11, SY-12), as the
// Connect client and the server do: the writes in order, all or none, then the reads. It is for one goroutine.
type Ahead struct {
	sync.Transport
	srv     *Server
	plan    []planned
	held    map[string]any   // answers to the reads, until something is sent that is not in the plan
	done    map[string][]any // answers to the writes, each for one request
	Plans   int              // plans with writes that were done
	Alone   []string         // the writes that were sent alone
	Reads   []string         // the reads that were sent alone
	Refuse  func() error     // called before the writes of a plan, if set
	Forgets bool             // the server acknowledges the writes of a plan and does not keep them (spec/04 SY-9)
}

// planned is a request of a plan: do sends it and returns its answer.
type planned struct {
	key   string
	write bool
	do    func() (any, error)
}

// Ahead returns the session as a transport that sends the requests of a plan together.
func (c *Session) Ahead() *Ahead { return &Ahead{Transport: c, srv: c.s} }

type planKey struct{}

// Ahead implements sync.AheadTransport.
func (a *Ahead) Ahead(ctx context.Context, plan func(context.Context)) (func(), error) {
	a.plan, a.held, a.done = nil, map[string]any{}, map[string][]any{}
	plan(context.WithValue(ctx, planKey{}, true))
	writes := slices.ContainsFunc(a.plan, func(p planned) bool { return p.write })
	if err := a.srv.AllOrNone(func() error { return a.write(writes) }); err != nil && !errors.Is(err, errForgotten) {
		a.held, a.done = nil, nil
		for _, refusal := range []error{sync.ErrSequence, sync.ErrNotFound, sync.ErrForbidden, sync.ErrRateLimited, sync.ErrInvalid} {
			if errors.Is(err, refusal) {
				return func() {}, nil
			}
		}
		return nil, err
	}
	if writes {
		a.Plans++
	}
	for _, p := range a.plan {
		if p.write {
			continue
		}
		if v, err := p.do(); err == nil {
			a.held[p.key] = v
		}
	}
	return func() { a.held, a.done = nil, nil }, nil
}

var errForgotten = errors.New("memserver: acknowledged and not kept")

func (a *Ahead) write(writes bool) error {
	if writes && a.Refuse != nil {
		if err := a.Refuse(); err != nil {
			return err
		}
	}
	for _, p := range a.plan {
		if !p.write {
			continue
		}
		v, err := p.do()
		if err != nil {
			return err
		}
		a.done[p.key] = append(a.done[p.key], v)
	}
	if writes && a.Forgets {
		return errForgotten
	}
	return nil
}

// AllOrNone runs fn. After an error it sets everything that the writes of a plan can change back to what it was before.
func (s *Server) AllOrNone(fn func() error) error {
	c := s.Clone()
	err := fn()
	if err == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writes, s.cursor, s.logs, s.vaults, s.accts, s.orgs = c.writes, c.cursor, c.logs, c.vaults, c.accts, c.orgs
	s.past, s.former, s.tree, s.idp, s.access = c.past, c.former, c.tree, c.idp, c.access
	return err
}

func step[T any](ctx context.Context, a *Ahead, write bool, do func(context.Context) (T, error), key ...any) (T, error) {
	k := fmt.Sprintf("%v", key)
	var zero T
	if ctx.Value(planKey{}) != nil {
		a.plan = append(a.plan, planned{k, write, func() (any, error) { return do(context.Background()) }})
		return zero, nil
	}
	if write {
		if l := a.done[k]; len(l) > 0 {
			a.done[k] = l[1:]
			return l[0].(T), nil
		}
		a.held = nil
		a.Alone = append(a.Alone, fmt.Sprint(key[0]))
		return do(ctx)
	}
	if sync.ReadsAgain(ctx) {
		a.held = nil
	}
	if v, ok := a.held[k]; ok {
		return v.(T), nil
	}
	a.Reads = append(a.Reads, fmt.Sprint(key[0]))
	return do(ctx)
}

// Open reports whether answers are still held.
func (a *Ahead) Open() bool { return a.held != nil || a.done != nil }

func (a *Ahead) put(ctx context.Context, do func(context.Context) error, key ...any) error {
	_, err := step(ctx, a, true, func(ctx context.Context) (struct{}, error) { return struct{}{}, do(ctx) }, key...)
	return err
}

// GetLog implements sync.Transport.
func (a *Ahead) GetLog(ctx context.Context, id logs.LogID, from uint64) ([][]byte, error) {
	return step(ctx, a, false, func(ctx context.Context) ([][]byte, error) { return a.Transport.GetLog(ctx, id, from) },
		"log", id, from)
}

// GetHeads implements sync.Transport.
func (a *Ahead) GetHeads(ctx context.Context, v logs.ID, from uint64) (sync.HeadPage, error) {
	return step(ctx, a, false, func(ctx context.Context) (sync.HeadPage, error) { return a.Transport.GetHeads(ctx, v, from) },
		"heads", v, from)
}

// GetBlobs implements sync.Transport.
func (a *Ahead) GetBlobs(ctx context.Context, v logs.ID, refs []sync.BlobRef) ([]sync.BlobData, error) {
	return step(ctx, a, false, func(ctx context.Context) ([]sync.BlobData, error) { return a.Transport.GetBlobs(ctx, v, refs) },
		"blobs", v, refs)
}

// GetEnvelopes implements sync.Transport.
func (a *Ahead) GetEnvelopes(ctx context.Context, to []byte, after uint64) ([]sync.Envelope, error) {
	return step(ctx, a, false, func(ctx context.Context) ([]sync.Envelope, error) { return a.Transport.GetEnvelopes(ctx, to, after) },
		"envelopes", to, after)
}

// GetVaultEnvelopes implements sync.Transport.
func (a *Ahead) GetVaultEnvelopes(ctx context.Context, v logs.ID, after uint64) ([]sync.Envelope, error) {
	return step(ctx, a, false, func(ctx context.Context) ([]sync.Envelope, error) {
		return a.Transport.GetVaultEnvelopes(ctx, v, after)
	},
		"vault envelopes", v, after)
}

// ListVaults implements sync.Transport.
func (a *Ahead) ListVaults(ctx context.Context) ([]sync.Membership, error) {
	return step(ctx, a, false, a.Transport.ListVaults, "vaults")
}

// ListVaultMembers implements sync.Transport.
func (a *Ahead) ListVaultMembers(ctx context.Context, v logs.ID) ([]sync.Membership, error) {
	return step(ctx, a, false, func(ctx context.Context) ([]sync.Membership, error) { return a.Transport.ListVaultMembers(ctx, v) },
		"members", v)
}

// GetGossip implements sync.Transport.
func (a *Ahead) GetGossip(ctx context.Context) ([][]byte, error) {
	return step(ctx, a, false, a.Transport.GetGossip, "gossip")
}

// AppendLog implements sync.Transport.
func (a *Ahead) AppendLog(ctx context.Context, id logs.LogID, e sync.Append) error {
	return a.put(ctx, func(ctx context.Context) error { return a.Transport.AppendLog(ctx, id, e) }, "append", id, e.Seq, e.Bytes)
}

// CreateVault implements sync.Transport.
func (a *Ahead) CreateVault(ctx context.Context, v logs.ID) error {
	return a.put(ctx, func(ctx context.Context) error { return a.Transport.CreateVault(ctx, v) }, "vault", v)
}

// PutBlobs implements sync.Transport.
func (a *Ahead) PutBlobs(ctx context.Context, v logs.ID, blobs ...sync.BlobData) error {
	return a.put(ctx, func(ctx context.Context) error { return a.Transport.PutBlobs(ctx, v, blobs...) }, "put blobs", v, blobs)
}

// PutHead implements sync.Transport.
func (a *Ahead) PutHead(ctx context.Context, v logs.ID, h sync.HeadAppend) error {
	return a.put(ctx, func(ctx context.Context) error { return a.Transport.PutHead(ctx, v, h) }, "put head", v, h.Record)
}

// PutEnvelope implements sync.Transport.
func (a *Ahead) PutEnvelope(ctx context.Context, e sync.Envelope) (uint64, error) {
	return step(ctx, a, true, func(ctx context.Context) (uint64, error) { return a.Transport.PutEnvelope(ctx, e) },
		"put envelope", e.Recipient, e.Payload)
}

// PutVaultEnvelope implements sync.Transport.
func (a *Ahead) PutVaultEnvelope(ctx context.Context, v, to logs.ID, seq uint64, payload []byte) (uint64, error) {
	return step(ctx, a, true, func(ctx context.Context) (uint64, error) {
		return a.Transport.PutVaultEnvelope(ctx, v, to, seq, payload)
	}, "put vault envelope", v, to, seq, payload)
}

// PutMachineEnvelope implements sync.Transport.
func (a *Ahead) PutMachineEnvelope(ctx context.Context, v, to logs.ID, seq uint64, payload []byte) (uint64, error) {
	return step(ctx, a, true, func(ctx context.Context) (uint64, error) {
		return a.Transport.PutMachineEnvelope(ctx, v, to, seq, payload)
	}, "put machine envelope", v, to, seq, payload)
}

// SetVaultMember implements sync.Transport.
func (a *Ahead) SetVaultMember(ctx context.Context, v, to logs.ID, role string, seq uint64) error {
	return a.put(ctx, func(ctx context.Context) error { return a.Transport.SetVaultMember(ctx, v, to, role, seq) },
		"vault member", v, to, role, seq)
}

// SetOrgMember implements sync.Transport.
func (a *Ahead) SetOrgMember(ctx context.Context, org, to logs.ID, role string) error {
	return a.put(ctx, func(ctx context.Context) error { return a.Transport.SetOrgMember(ctx, org, to, role) },
		"org member", org, to, role)
}
