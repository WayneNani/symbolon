package client

import (
	"context"
	"errors"
	"slices"
	stdsync "sync"

	"google.golang.org/protobuf/proto"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/api/gen/symbolon/v1/symbolonv1connect"
	"github.com/WayneNani/symbolon/core/sync"
)

// maxQueries is the server's limit of one SyncService.Read.
const maxQueries = 64

// readMethod returns the method of a request that a Read may hold (sync.proto), "" for any other.
func readMethod(req any) string {
	switch req.(type) {
	case *symbolonv1.GetAccountLogRequest:
		return symbolonv1connect.AccountServiceGetAccountLogProcedure
	case *symbolonv1.GetEnvelopesRequest:
		return symbolonv1connect.AccountServiceGetEnvelopesProcedure
	case *symbolonv1.GetGossipRequest:
		return symbolonv1connect.AccountServiceGetGossipProcedure
	case *symbolonv1.ListAuthoritiesRequest:
		return symbolonv1connect.AuthServiceListAuthoritiesProcedure
	case *symbolonv1.ListEmergencyRequestsRequest:
		return symbolonv1connect.EmergencyServiceListEmergencyRequestsProcedure
	case *symbolonv1.GetOrgLogRequest:
		return symbolonv1connect.SharingServiceGetOrgLogProcedure
	case *symbolonv1.GetPeerAccountLogRequest:
		return symbolonv1connect.SharingServiceGetPeerAccountLogProcedure
	case *symbolonv1.GetVaultEnvelopesRequest:
		return symbolonv1connect.SharingServiceGetVaultEnvelopesProcedure
	case *symbolonv1.ListVaultsRequest:
		return symbolonv1connect.SharingServiceListVaultsProcedure
	case *symbolonv1.GetHeadsRequest:
		return symbolonv1connect.VaultServiceGetHeadsProcedure
	case *symbolonv1.GetVaultLogRequest:
		return symbolonv1connect.VaultServiceGetVaultLogProcedure
	}
	return ""
}

// keepsHeld reports a request that may be sent while answers are held. Its answer can name a position that a held log does
// not have yet, but the engine then fetches that log again (sync.Again, SY-8) or does not look at logs at all. Every other
// request ends the held answers: it may change something, or its answer may say that a held log is old, such as the
// transparency tree, gossip or a list of the server (an old log would look like a rollback).
func keepsHeld(req any) bool {
	switch req.(type) {
	case *symbolonv1.GetAccountLogRequest, *symbolonv1.GetPeerAccountLogRequest, *symbolonv1.GetOrgLogRequest,
		*symbolonv1.GetVaultLogRequest, *symbolonv1.GetHeadsRequest, *symbolonv1.GetEnvelopesRequest,
		*symbolonv1.GetVaultEnvelopesRequest, *symbolonv1.GetItemBlobsRequest, *symbolonv1.ReadRequest,
		*symbolonv1.ListAgentRequestsRequest: // the last one comes from another goroutine
		return true
	}
	return false
}

// maxHeld bounds the answers held during one sync (docs/android.md, memory budget): as much as one Read answers, and the same again.
const maxHeld = 8 << 20

// answers holds what the server answered during one sync (spec/04 SY-11), by method and encoded request.
type answers struct {
	changes uint64 // Session.changes when they were asked for

	mu   stdsync.Mutex
	held map[string]proto.Message
	room int // bytes that still fit
}

// get returns a copy: what a caller does with an answer does not reach the next one.
func (a *answers) get(key string) proto.Message {
	a.mu.Lock()
	defer a.mu.Unlock()
	if res, ok := a.held[key]; ok {
		return proto.Clone(res)
	}
	return nil
}

func (a *answers) put(key string, res proto.Message) {
	n := proto.Size(res)
	a.mu.Lock()
	defer a.mu.Unlock()
	if n > a.room {
		return
	}
	a.room -= n
	a.held[key] = proto.Clone(res)
}

// planned collects the requests of a plan (Ahead) instead of sending them.
type planned struct {
	queries []*symbolonv1.Query
	empty   []proto.Message // the response type of each query
}

type planKey struct{}

var errPlanned = errors.New("client: planned, not sent")

// Ahead implements sync.AheadTransport: it asks the server in one request for everything plan asks for and holds the
// answers until end is called. A read with the same request is answered from them, also more than once, and so are the
// logs, heads and envelopes that plan left out after they were sent once. Every read of a plan finds nothing and is not
// sent.
//
// A held answer never hides what the server holds now where that matters: a read marked with sync.Again and most
// requests that are sent (keepsHeld) end all of them, and what the server left out or refused is no answer: it is asked
// for alone. Only a server that cannot be reached is an error (ErrUnavailable): each read would wait for it again.
func (s *Session) Ahead(ctx context.Context, plan func(context.Context)) (end func(), err error) {
	p := &planned{}
	plan(context.WithValue(ctx, planKey{}, p))
	a := &answers{changes: s.changes.Load(), held: map[string]proto.Message{}, room: maxHeld}
	if n := min(len(p.queries), maxQueries); n > 0 {
		res, err := unary(ctx, s, s.svc.sync.Read, &symbolonv1.ReadRequest{Queries: p.queries[:n]})
		if errors.Is(err, ErrUnavailable) {
			return nil, err
		}
		for i, r := range res.GetAnswers() {
			if i < n && r.Response != nil && proto.Unmarshal(r.Response, p.empty[i]) == nil {
				a.put(heldKey(p.queries[i]), p.empty[i])
			}
		}
	}
	s.ahead.Store(a)
	return func() { s.ahead.CompareAndSwap(a, nil) }, nil
}

func heldKey(q *symbolonv1.Query) string { return q.GetMethod() + string(q.GetRequest()) }

// holding returns the answers of a sync that runs, nil if there are none or something may have changed since.
func (s *Session) holding() *answers {
	a := s.ahead.Load()
	if a == nil || a.changes != s.changes.Load() {
		return nil
	}
	return a
}

// held answers req from the answers of Ahead or sends it with send.
func held[Req, Res any](ctx context.Context, s *Session, req *Req, send func() (*Res, error)) (*Res, error) {
	p, planning := ctx.Value(planKey{}).(*planned)
	method := readMethod(req)
	if !keepsHeld(req) {
		ask := send
		send = func() (*Res, error) {
			s.changes.Add(1) // before: no held answer from now on; after: none that a sync asked for meanwhile
			defer s.changes.Add(1)
			return ask()
		}
	}
	if method == "" && planning {
		return nil, errPlanned
	}
	if sync.ReadsAgain(ctx) {
		s.changes.Add(1)
	}
	a := s.holding()
	if method == "" || a == nil && !planning {
		return send()
	}
	b := must(proto.MarshalOptions{Deterministic: true}.Marshal(any(req).(proto.Message))) // no text in these requests
	q := &symbolonv1.Query{Method: method, Request: b}
	key := heldKey(q)
	if planning {
		if !slices.ContainsFunc(p.queries, func(o *symbolonv1.Query) bool { return heldKey(o) == key }) {
			p.queries, p.empty = append(p.queries, q), append(p.empty, any(new(Res)).(proto.Message))
		}
		return new(Res), nil // an empty last page, so that a read which asks for several lists names them all
	}
	if res, ok := any(a.get(key)).(*Res); ok {
		return res, nil
	}
	res, err := send()
	if err == nil {
		a.put(key, any(res).(proto.Message))
	}
	return res, err
}
