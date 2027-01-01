package client_test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/api/gen/symbolon/v1/symbolonv1connect"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

const (
	readPath  = symbolonv1connect.SyncServiceReadProcedure
	headsPath = symbolonv1connect.VaultServiceGetHeadsProcedure
	envsPath  = symbolonv1connect.AccountServiceGetEnvelopesProcedure
)

// fakeSync answers the queries of a Read with the other services of the fake.
type fakeSync struct{ next http.Handler }

func (s fakeSync) Read(ctx context.Context, m *symbolonv1.ReadRequest) (*symbolonv1.ReadResponse, error) {
	if len(m.GetQueries()) > 64 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("queries"))
	}
	res := &symbolonv1.ReadResponse{}
	for _, q := range m.GetQueries() {
		r := httptest.NewRequestWithContext(ctx, http.MethodPost, q.GetMethod(), bytes.NewReader(q.GetRequest()))
		r.Header.Set("Content-Type", "application/proto")
		r.Header.Set("Connect-Protocol-Version", "1")
		w := httptest.NewRecorder()
		s.next.ServeHTTP(w, r)
		a := &symbolonv1.Answer{}
		if w.Code == http.StatusOK {
			a.Response = append([]byte{}, w.Body.Bytes()...)
		}
		res.Answers = append(res.Answers, a)
	}
	return res, nil
}

// aheadRig is an account with a vault of one head and one envelope.
type aheadRig struct {
	t     *testing.T
	ctx   context.Context
	f     *fake
	s     *client.Session
	vault logs.ID
}

func newAheadRig(t *testing.T) *aheadRig {
	f := newFake(t)
	r := &aheadRig{t: t, ctx: context.Background(), f: f, s: create(t, f, f.client(), "alice").s, vault: logs.NewID()}
	ok(t, r.s.CreateVault(r.ctx, r.vault))
	r.head(0, nil)
	r.put()
	return r
}

func (r *aheadRig) head(seq uint64, prev *logs.Hash) {
	r.t.Helper()
	ok(r.t, r.s.PutHead(r.ctx, r.vault, sync.HeadAppend{Seq: seq, Prev: prev, Hash: logs.Hash{byte(seq + 1)}, Record: []byte{byte(seq)}}))
}

func (r *aheadRig) put() {
	r.t.Helper()
	_, err := r.s.PutEnvelope(r.ctx, sync.Envelope{ID: logs.NewID(), Recipient: []byte("wrap/a"), Payload: []byte("payload")})
	ok(r.t, err)
}

// ahead asks for the heads and the envelopes ahead.
func (r *aheadRig) ahead() func() {
	r.t.Helper()
	return r.plan(func(ctx context.Context) { r.heads(ctx); r.envs(ctx) })
}

func (r *aheadRig) plan(fn func(context.Context)) func() {
	r.t.Helper()
	end, err := r.s.Ahead(r.ctx, fn)
	ok(r.t, err)
	return end
}

func (r *aheadRig) heads(ctx context.Context) int {
	r.t.Helper()
	p, err := r.s.GetHeads(ctx, r.vault, 0)
	ok(r.t, err)
	return len(p.Records)
}

func (r *aheadRig) envs(ctx context.Context) []sync.Envelope {
	r.t.Helper()
	e, err := r.s.GetEnvelopes(ctx, []byte("wrap/a"), 0)
	ok(r.t, err)
	return e
}

// asked runs fn and returns how often the server was asked for heads, alone or in a Read.
func (r *aheadRig) asked(fn func()) int {
	n := r.f.count(headsPath)
	fn()
	return r.f.count(headsPath) - n
}

// reads reads the heads and wants want of them, from the server or from a held answer.
func (r *aheadRig) reads(what string, want int, sent bool) {
	r.t.Helper()
	n := r.asked(func() {
		if got := r.heads(r.ctx); got != want {
			r.t.Errorf("%s: %d heads, want %d", what, got, want)
		}
	})
	if (n > 0) != sent {
		r.t.Errorf("%s: asked the server %d times, want it asked: %v", what, n, sent)
	}
}

// TestAhead (04 SY-11): one request brings the answers of a plan; the same reads get them as often as they ask, each a
// copy of its own, until the end. A read outside the plan is sent once.
func TestAhead(t *testing.T) {
	r := newAheadRig(t)
	before := r.f.count(readPath)
	var end func()
	if n := r.asked(func() { end = r.ahead() }); n != 1 || r.f.count(readPath) != before+1 {
		t.Fatalf("asked %d times, %d reads", n, r.f.count(readPath)-before)
	}
	r.reads("first", 1, false)
	r.reads("second", 1, false)
	e := r.envs(r.ctx)
	e[0].Payload[0] = 'X'
	if again := r.envs(r.ctx); string(again[0].Payload) != "payload" {
		t.Fatalf("a caller changed the held answer: %s", again[0].Payload)
	}
	const logPath = symbolonv1connect.AccountServiceGetAccountLogProcedure
	logReads := r.f.count(logPath)
	for range 2 {
		l, err := r.s.GetLog(r.ctx, accountLog(r.s.Account()), 0)
		ok(t, err)
		if len(l) != 1 {
			t.Fatalf("log %v", l)
		}
	}
	if n := r.f.count(logPath) - logReads; n != 1 {
		t.Fatalf("a log outside the plan was sent %d times", n)
	}
	r.reads("after the log", 1, false)
	end()
	r.reads("after the end", 1, true)

	// A refused read is refused each time, and never held as an empty answer.
	end = r.ahead()
	for range 2 {
		if _, err := r.s.GetLog(r.ctx, logs.LogID{Kind: logs.KindOrg, ID: r.vault}, 0); err == nil {
			t.Fatal("no error for an org that does not exist")
		}
	}
	// A plan sends nothing either while another sync holds answers.
	n := r.asked(func() { r.ahead()() })
	if n != 1 {
		t.Fatalf("a second plan asked %d times", n)
	}
	end()

	// The end of an earlier sync does not end a later one; a plan without reads sends nothing.
	later := r.ahead()
	end()
	r.reads("after the end of another", 1, false)
	later()
	before = r.f.count(readPath)
	r.plan(func(context.Context) {})()
	if r.f.count(readPath) != before {
		t.Fatal("sent an empty Read")
	}
}

// TestAheadPlanSendsNothing: no call of a plan reaches the server, also not one that no Read may hold.
func TestAheadPlanSendsNothing(t *testing.T) {
	r := newAheadRig(t)
	n := r.f.count(symbolonv1connect.VaultServiceCreateVaultProcedure)
	defer r.plan(func(ctx context.Context) {
		if r.s.CreateVault(ctx, logs.NewID()) == nil {
			t.Error("created a vault in a plan")
		}
	})()
	if r.f.count(symbolonv1connect.VaultServiceCreateVaultProcedure) != n {
		t.Fatal("sent")
	}
}

// TestAheadEnds: an own write, a read that has to reach the server (SY-8) and a write that was under way while the
// answers were fetched end all held answers.
func TestAheadEnds(t *testing.T) {
	r := newAheadRig(t)
	defer r.ahead()()
	r.head(1, &logs.Hash{1})
	r.reads("after a write", 2, true)
	r.reads("after a write, again", 2, true)

	defer r.ahead()()
	r.reads("held", 2, false)
	if n := r.asked(func() { r.heads(sync.Again(r.ctx)) }); n != 1 {
		t.Fatalf("a repeated fetch asked %d times", n)
	}
	r.reads("after a repeated fetch", 2, true)

	// Lists and reports can be newer than the held logs; in the plan they come from the same state.
	for name, read := range map[string]func(context.Context) error{
		"vaults": func(ctx context.Context) error { return second(r.s.ListVaults(ctx)) },
		"gossip": func(ctx context.Context) error { return second(r.s.GetGossip(ctx)) },
		"tree":   func(ctx context.Context) error { return second(r.s.GetTreeHead(ctx, treeOrigin)) },
	} {
		end := r.ahead()
		ok(t, read(r.ctx))
		r.reads("after a live read: "+name, 2, true)
		end()
		if name != "tree" {
			end = r.plan(func(ctx context.Context) { r.heads(ctx); ok(t, read(ctx)) })
			ok(t, read(r.ctx))
			r.reads("after a held read: "+name, 2, false)
			end()
		}
	}

	// Blobs are named by their content.
	defer r.ahead()()
	_, err := r.s.GetBlobs(r.ctx, r.vault, []sync.BlobRef{{Item: logs.NewID()}})
	ok(t, err)
	r.reads("after blobs", 2, false)

	// From the moment a write is sent nothing is held any more.
	end := r.ahead()
	r.f.hook(symbolonv1connect.VaultServiceCreateVaultProcedure, func(connect.AnyRequest) (connect.AnyResponse, error) {
		r.reads("during a write", 2, true)
		return connect.NewResponse(&symbolonv1.CreateVaultResponse{}), nil
	})
	ok(t, r.s.CreateVault(r.ctx, logs.NewID()))
	end()

	arrived, proceed, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	r.f.hook(symbolonv1connect.VaultServiceCreateVaultProcedure, func(connect.AnyRequest) (connect.AnyResponse, error) {
		close(arrived)
		<-proceed
		return connect.NewResponse(&symbolonv1.CreateVaultResponse{}), nil
	})
	go func() {
		defer close(done)
		ok(t, r.s.CreateVault(r.ctx, logs.NewID()))
	}()
	<-arrived
	defer r.ahead()()
	r.reads("while a write is under way", 2, false) // asked for after the write was sent, and not stored yet
	close(proceed)
	<-done
	r.reads("after a write that was under way", 2, true)
}

// TestAheadMissing: what a Read does not answer, whatever the reason, is asked for alone and never taken as "nothing".
func TestAheadMissing(t *testing.T) {
	r := newAheadRig(t)
	full, err := proto.Marshal(&symbolonv1.GetHeadsResponse{})
	ok(t, err)
	for name, res := range map[string]*symbolonv1.ReadResponse{
		"no answer": {}, "refused": {Answers: []*symbolonv1.Answer{{}, {}}}, "no message": {Answers: []*symbolonv1.Answer{{Response: []byte{0xff}}}},
	} {
		r.f.hook(readPath, func(connect.AnyRequest) (connect.AnyResponse, error) { return connect.NewResponse(res), nil })
		end := r.ahead()
		r.reads(name, 1, true)
		end()
	}
	r.f.hook(readPath, func(connect.AnyRequest) (connect.AnyResponse, error) {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("old"))
	})
	end := r.ahead()
	r.reads("no Read", 1, true)
	r.reads("no Read, again", 1, false)
	end()
	// A server that cannot be reached is the one error: the sync ends here and does not wait for each read.
	r.f.hook(readPath, func(connect.AnyRequest) (connect.AnyResponse, error) {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("down"))
	})
	_, err = r.s.Ahead(r.ctx, func(ctx context.Context) { r.heads(ctx) })
	is(t, "unreachable", err, client.ErrUnavailable)
	r.reads("nothing is held", 1, true)
	// More answers than queries: the rest belongs to nothing.
	r.f.hook(readPath, func(connect.AnyRequest) (connect.AnyResponse, error) {
		return connect.NewResponse(&symbolonv1.ReadResponse{Answers: []*symbolonv1.Answer{{}, {}, {Response: full}, {}}}), nil
	})
	end = r.ahead()
	r.reads("more answers", 1, true)
	end()
}

// TestAheadLimits: at most 64 queries in a Read, the rest is asked for alone, and the held answers are bounded.
func TestAheadLimits(t *testing.T) {
	r := newAheadRig(t)
	end := r.plan(func(ctx context.Context) {
		for n := range uint64(64) {
			_, _ = r.s.GetHeads(ctx, r.vault, 1000+n)
			_, _ = r.s.GetHeads(ctx, r.vault, 1000+n) // once in the Read
		}
		r.heads(ctx)
	})
	if n := r.asked(func() { _, _ = r.s.GetHeads(r.ctx, r.vault, 1063) }); n != 0 {
		t.Fatal("the 64th query was not held")
	}
	r.reads("the 65th", 1, true)
	end()

	big := connect.NewResponse(&symbolonv1.GetEnvelopesResponse{Envelopes: []*symbolonv1.Envelope{
		{EnvelopeId: make([]byte, 16), Recipient: []byte("wrap/a"), Payload: make([]byte, 5<<20), Cursor: 1}}})
	r.f.hook(envsPath, func(connect.AnyRequest) (connect.AnyResponse, error) { return big, nil })
	defer r.plan(func(context.Context) {})()
	before := r.f.count(envsPath)
	for _, recipient := range []string{"wrap/a", "wrap/b"} {
		for range 2 {
			_, err := r.s.GetEnvelopes(r.ctx, []byte(recipient), 0)
			ok(t, err)
		}
	}
	if n := r.f.count(envsPath) - before; n != 3 { // the second answer does not fit beside the first
		t.Fatalf("%d requests, want 3", n)
	}
}
