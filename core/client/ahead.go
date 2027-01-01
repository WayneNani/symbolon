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

// Limits of one SyncService.Read or Write: the server's for queries and for commands, and the bytes of the commands, which
// leave room for the queries (maxRequest).
const (
	maxQueries      = 64
	maxCommands     = 64
	maxCommandBytes = 3 << 19
)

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
	case *symbolonv1.ListVaultMembersRequest:
		return symbolonv1connect.SharingServiceListVaultMembersProcedure
	case *symbolonv1.ListVaultsRequest:
		return symbolonv1connect.SharingServiceListVaultsProcedure
	case *symbolonv1.GetHeadsRequest:
		return symbolonv1connect.VaultServiceGetHeadsProcedure
	case *symbolonv1.GetItemBlobsRequest:
		return symbolonv1connect.VaultServiceGetItemBlobsProcedure
	case *symbolonv1.GetVaultLogRequest:
		return symbolonv1connect.VaultServiceGetVaultLogProcedure
	}
	return ""
}

// writeMethod returns the method of a request that a Write may do (sync.proto), "" for any other.
func writeMethod(req any) string {
	switch req.(type) {
	case *symbolonv1.AppendAccountLogEntryRequest:
		return symbolonv1connect.AccountServiceAppendAccountLogEntryProcedure
	case *symbolonv1.PutEnvelopeRequest:
		return symbolonv1connect.AccountServicePutEnvelopeProcedure
	case *symbolonv1.RegisterAuthorityRequest:
		return symbolonv1connect.AuthServiceRegisterAuthorityProcedure
	case *symbolonv1.PutMachineEnvelopeRequest:
		return symbolonv1connect.MachineServicePutMachineEnvelopeProcedure
	case *symbolonv1.AppendOrgLogEntryRequest:
		return symbolonv1connect.SharingServiceAppendOrgLogEntryProcedure
	case *symbolonv1.PutVaultEnvelopeRequest:
		return symbolonv1connect.SharingServicePutVaultEnvelopeProcedure
	case *symbolonv1.SetOrgMemberRequest:
		return symbolonv1connect.SharingServiceSetOrgMemberProcedure
	case *symbolonv1.SetVaultMemberRequest:
		return symbolonv1connect.SharingServiceSetVaultMemberProcedure
	case *symbolonv1.AppendVaultLogEntryRequest:
		return symbolonv1connect.VaultServiceAppendVaultLogEntryProcedure
	case *symbolonv1.CreateVaultRequest:
		return symbolonv1connect.VaultServiceCreateVaultProcedure
	case *symbolonv1.PutHeadRequest:
		return symbolonv1connect.VaultServicePutHeadProcedure
	case *symbolonv1.PutItemBlobsRequest:
		return symbolonv1connect.VaultServicePutItemBlobsProcedure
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

// answers holds what the server answered to one Ahead (spec/04 SY-11, SY-12), by method and encoded request.
type answers struct {
	changes uint64 // Session.changes when they were asked for

	mu   stdsync.Mutex
	held map[string]proto.Message
	room int                        // bytes that still fit
	done map[string][]proto.Message // the writes that were done, each until it is asked for once
}

// wrote returns the answer of a write that Ahead did, nil if there is none left.
func (a *answers) wrote(key string) proto.Message {
	a.mu.Lock()
	defer a.mu.Unlock()
	l := a.done[key]
	if len(l) == 0 {
		return nil
	}
	a.done[key] = l[1:]
	return l[0]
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
	mu       stdsync.Mutex
	queries  []*symbolonv1.Query
	empty    []proto.Message // the response type of each query
	commands []command
}

// command is a planned write with its key and response type.
type command struct {
	*symbolonv1.Command
	key   string
	empty proto.Message
}

type planKey struct{}

var errPlanned = errors.New("client: planned, not sent")

// Ahead implements sync.AheadTransport: it asks the server in one request for everything plan asks for and holds the
// answers until end is called. A read with the same request is answered from them, also more than once, and so are the
// logs, heads and envelopes that plan left out after they were sent once. Every read of a plan finds nothing and is not
// sent.
//
// The writes of a plan are done in order before the reads are answered, all or none. The same write afterwards, once for
// each in the plan, is not sent again. More than one request can hold go in several, in order.
//
// A held answer never hides what the server holds now where that matters: a read marked with sync.Again and most
// requests that are sent (keepsHeld) end all of them, and what the server left out or refused is no answer: it is asked
// for alone. An error is a server that cannot be reached (ErrUnavailable): each read would wait for it again. With writes it
// is also sync.ErrConflict (nothing was done) and every error that leaves open whether they were done. Any other refusal is
// no error: nothing was done, and the write alone gets the reason.
func (s *Session) Ahead(ctx context.Context, plan func(context.Context)) (end func(), err error) {
	p := &planned{}
	plan(context.WithValue(ctx, planKey{}, p))
	a := &answers{changes: s.changes.Load(), held: map[string]proto.Message{}, room: maxHeld, done: map[string][]proto.Message{}}
	p.queries = p.queries[:min(len(p.queries), maxQueries)]
	if len(p.commands) > 0 {
		err = s.write(ctx, p, a)
	} else if len(p.queries) > 0 {
		var res *symbolonv1.ReadResponse
		if res, err = unary(ctx, s, s.svc.sync.Read, &symbolonv1.ReadRequest{Queries: p.queries}); !errors.Is(err, ErrUnavailable) {
			err = nil
		}
		a.hold(p, res.GetAnswers())
	}
	if err != nil {
		return nil, err
	}
	s.ahead.Store(a)
	return func() { s.ahead.CompareAndSwap(a, nil) }, nil
}

// write sends the commands of p, and the queries with the last ones.
func (s *Session) write(ctx context.Context, p *planned, a *answers) error {
	for rest := p.commands; len(rest) > 0; {
		n, size := 1, len(rest[0].Request)
		for n < min(maxCommands, len(rest)) && size+len(rest[n].Request) <= maxCommandBytes {
			size += len(rest[n].Request)
			n++
		}
		req := &symbolonv1.WriteRequest{}
		for _, c := range rest[:n] {
			req.Commands = append(req.Commands, c.Command)
		}
		now := rest[:n]
		if rest = rest[n:]; len(rest) == 0 {
			req.Queries = p.queries
		}
		res, err := unary(ctx, s, s.svc.sync.Write, req)
		if refused(err) {
			return nil
		}
		if err != nil {
			return err
		}
		a.changes += 2 // this request
		if len(res.GetResponses()) != len(now) {
			return ErrProtocol
		}
		for i, c := range now {
			if proto.Unmarshal(res.GetResponses()[i], c.empty) != nil {
				return ErrProtocol
			}
			a.done[c.key] = append(a.done[c.key], c.empty)
		}
		a.hold(p, res.GetAnswers())
	}
	return nil
}

// refused reports an answer after which a Write has done nothing and its writes may get another one alone.
func refused(err error) bool {
	return slices.ContainsFunc([]error{sync.ErrSequence, sync.ErrNotFound, sync.ErrForbidden, sync.ErrRateLimited, sync.ErrInvalid,
		ErrUnimplemented}, func(target error) bool { return errors.Is(err, target) })
}

// hold keeps the answers to the queries of p.
func (a *answers) hold(p *planned, list []*symbolonv1.Answer) {
	for i, r := range list {
		if i < len(p.queries) && r.Response != nil && proto.Unmarshal(r.Response, p.empty[i]) == nil {
			a.put(heldKey(p.queries[i]), p.empty[i])
		}
	}
}

func heldKey(q *symbolonv1.Query) string { return q.GetMethod() + string(q.GetRequest()) }

// encode returns the bytes of a request. There is no invalid text in the requests of a Read or Write.
func encode(m proto.Message) []byte {
	return must(proto.MarshalOptions{Deterministic: true}.Marshal(m))
}

// commandOf returns a write of a plan. Its key leaves the id of an envelope out: it is new for each call, and only the
// content decides whether two are the same.
func commandOf(method string, req, empty proto.Message) command {
	c := command{Command: &symbolonv1.Command{Method: method, Request: encode(req)}, empty: empty}
	c.key = method + string(c.Request)
	if id := req.ProtoReflect().Descriptor().Fields().ByName("envelope_id"); id != nil {
		req = proto.Clone(req)
		req.ProtoReflect().Clear(id)
		c.key = method + string(encode(req))
	}
	return c
}

// add notes a request of a plan. The empty response is an empty last page, so that a read which asks for several lists
// names them all.
func (p *planned) add(req, empty proto.Message) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if m := writeMethod(req); m != "" {
		p.commands = append(p.commands, commandOf(m, req, empty))
		return nil
	}
	m := readMethod(req)
	if m == "" {
		return errPlanned
	}
	q := &symbolonv1.Query{Method: m, Request: encode(req)}
	if !slices.ContainsFunc(p.queries, func(o *symbolonv1.Query) bool { return heldKey(o) == heldKey(q) }) {
		p.queries, p.empty = append(p.queries, q), append(p.empty, empty)
	}
	return nil
}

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
	msg := any(req).(proto.Message)
	if p, planning := ctx.Value(planKey{}).(*planned); planning {
		res := new(Res)
		if err := p.add(msg, any(new(Res)).(proto.Message)); err != nil {
			return nil, err
		}
		return res, nil
	}
	if m, a := writeMethod(req), s.ahead.Load(); m != "" && a != nil {
		if res, ok := any(a.wrote(commandOf(m, msg, nil).key)).(*Res); ok {
			return res, nil
		}
	}
	if !keepsHeld(req) {
		ask := send
		send = func() (*Res, error) {
			s.changes.Add(1) // before: no held answer from now on; after: none that a sync asked for meanwhile
			defer s.changes.Add(1)
			return ask()
		}
	}
	if sync.ReadsAgain(ctx) {
		s.changes.Add(1)
	}
	method, a := readMethod(req), s.holding()
	if method == "" || a == nil {
		return send()
	}
	key := method + string(encode(msg))
	if res, ok := any(a.get(key)).(*Res); ok {
		return res, nil
	}
	res, err := send()
	if err == nil && method != symbolonv1connect.VaultServiceGetItemBlobsProcedure { // revisions are fetched once
		a.put(key, any(res).(proto.Message))
	}
	return res, err
}
